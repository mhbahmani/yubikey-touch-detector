package detector

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/maximbaz/yubikey-touch-detector/notifier"
)

// sshOptionsWithValue lists ssh flags that consume the following argument
const sshOptionsWithValue = "BbcDEeFIiJLlmOoPpQRSWw"

// sshRequestDetail describes the client connected to the agent socket: the
// destination for ssh, otherwise the name and PID of the requesting process,
// e.g. ssh-keygen signing a git commit.
func sshRequestDetail(conn net.Conn) notifier.TouchContext {
	cred, ok := peerCredentials(conn)
	if !ok {
		return notifier.TouchContext{}
	}
	if ctx := describeSSHProcess(int(cred.Pid)); ctx != (notifier.TouchContext{}) {
		return ctx
	}
	return requesterContext(int(cred.Pid))
}

// describeSSHProcess reads the user, host, and remote address of an ssh process
func describeSSHProcess(pid int) notifier.TouchContext {
	argv, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return notifier.TouchContext{}
	}
	args := strings.Split(strings.TrimRight(string(argv), "\x00"), "\x00")
	if len(args) == 0 || filepath.Base(args[0]) != "ssh" {
		return notifier.TouchContext{}
	}

	user, host := splitSSHTarget(parseSSHTarget(args[1:]))
	var ip, port string
	if address := remoteAddress(pid); address != "" {
		ip, port, _ = net.SplitHostPort(address)
	}
	return notifier.TouchContext{User: user, Host: host, IP: ip, Port: port, Ansible: hasAnsibleAncestor(pid), App: requestingApp(pid)}
}

func hasAnsibleAncestor(pid int) bool {
	for depth := 0; depth < 32 && pid > 1; depth++ {
		switch processName(pid) {
		case "ansible", "ansible-playboo", "ansible-playbook":
			return true
		}
		pid = parentPID(pid)
	}
	return false
}

// splitSSHTarget splits "user@host" into its parts
func splitSSHTarget(target string) (user, host string) {
	if i := strings.LastIndex(target, "@"); i >= 0 {
		return target[:i], target[i+1:]
	}
	return "", target
}

// parseSSHTarget returns "user@host" (or just "host") from ssh arguments
func parseSSHTarget(args []string) string {
	var user, host string
	for i := 0; i < len(args) && host == ""; i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				host = args[i+1]
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			host = arg
			break
		}
		for j := 1; j < len(arg); j++ {
			flag := arg[j]
			if !strings.ContainsRune(sshOptionsWithValue, rune(flag)) {
				continue
			}
			value := arg[j+1:]
			if value == "" && i+1 < len(args) {
				i++
				value = args[i]
			}
			if flag == 'l' {
				user = value
			}
			break
		}
	}

	if host == "" {
		return ""
	}
	if !strings.Contains(host, "@") && user != "" {
		host = user + "@" + host
	}
	return host
}

// remoteAddress returns the peer "ip:port" of the first established TCP
// connection owned by pid
func remoteAddress(pid int) string {
	inodes := socketInodes(pid)
	if len(inodes) == 0 {
		return ""
	}

	for _, table := range []string{"tcp", "tcp6"} {
		content, err := os.ReadFile(fmt.Sprintf("/proc/net/%s", table))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n")[1:] {
			fields := strings.Fields(line)
			// Field 3 is the state, 1 is ESTABLISHED
			if len(fields) < 10 || fields[3] != "01" || !inodes[fields[9]] {
				continue
			}
			if ip, port, ok := decodeProcAddress(fields[2]); ok {
				return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
			}
		}
	}
	return ""
}

// socketInodes lists the inode numbers of all sockets held open by pid
func socketInodes(pid int) map[string]bool {
	inodes := make(map[string]bool)
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return inodes
	}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "fd", entry.Name()))
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
	}
	return inodes
}

// decodeProcAddress parses an address from /proc/net/tcp(6), which stores each
// 32-bit word of the IP in little-endian order, as "HEXIP:HEXPORT"
func decodeProcAddress(value string) (net.IP, uint16, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil || (len(raw) != net.IPv4len && len(raw) != net.IPv6len) {
		return nil, 0, false
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return ip, uint16(port), true
}

// touchContextForDevice describes the request that is talking to a FIDO
// device directly. The process holding the hidraw node open is the ssh client
// itself (ed25519-sk key), an SSH agent helper, or the application making the
// request, e.g. a browser during a WebAuthn operation.
func touchContextForDevice(devicePath string) notifier.TouchContext {
	fds, err := filepath.Glob("/proc/[0-9]*/fd/*")
	if err != nil {
		return notifier.TouchContext{}
	}
	self := os.Getpid()
	for _, fd := range fds {
		if target, err := os.Readlink(fd); err != nil || target != devicePath {
			continue
		}
		holder, err := strconv.Atoi(strings.Split(fd, "/")[2])
		if err != nil {
			continue
		}
		// The detector itself holds the device open to watch for touches
		if holder == self {
			continue
		}
		for depth, pid := 0, holder; depth < 4 && pid > 1; depth, pid = depth+1, parentPID(pid) {
			if ctx := describeSSHProcess(pid); ctx != (notifier.TouchContext{}) {
				log.Debugf("Touch request on %s comes from %+v", devicePath, ctx)
				return ctx
			}
			if isSSHAgentProcess(processName(pid)) {
				// The key is used through an SSH agent; its client cannot be
				// found from the device
				log.Debugf("Touch request on %s goes through an SSH agent", devicePath)
				return sshDetailForAgentRequest()
			}
		}
		// The holder is the application itself, e.g. a browser; the agent
		// fallback must not run here, it could blame an unrelated ssh session
		ctx := requesterContext(holder)
		log.Debugf("Touch request on %s comes from %s (PID %d)", devicePath, ctx.Process, ctx.PID)
		return ctx
	}
	log.Debugf("No process found holding %s open, checking ssh sessions using an agent", devicePath)
	return sshDetailForAgentRequest()
}

// processName reads the name of a process from /proc/<pid>/comm
func processName(pid int) string {
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}

// isSSHAgentProcess reports whether a process name belongs to an SSH agent.
func isSSHAgentProcess(name string) bool {
	switch name {
	case "ssh-agent", "gcr-ssh-agent", "gnome-keyring-d":
		return true
	}
	return false
}

// sshDetailForAgentRequest handles security keys used through an SSH agent.
// The agent (e.g. gnome-keyring or ssh-agent) talks to the device and runs
// ssh-sk-helper as its own child, so the ssh client cannot be found from the
// device. Instead, look for ssh clients that use an agent and have a live TCP
// connection. Concurrent requests are reported as possible destinations.
func sshDetailForAgentRequest() notifier.TouchContext {
	procs, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		return notifier.TouchContext{}
	}
	var clients []agentClient
	for _, proc := range procs {
		argv, err := os.ReadFile(proc)
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(argv), "\x00"), "\x00")
		if len(args) == 0 || filepath.Base(args[0]) != "ssh" {
			continue
		}
		pid, err := strconv.Atoi(strings.Split(proc, "/")[2])
		if err != nil {
			continue
		}
		agent := sshAgentSocket(pid)
		if agent == "" {
			continue
		}
		inodes := socketInodes(pid)
		if !hasOpenUnixSocket(pid, inodes) {
			continue
		}
		if ctx := describeSSHProcess(pid); ctx.IP != "" {
			clients = append(clients, agentClient{ctx, agent, inodes})
		}
	}
	var sockets []byte
	parallelAnsible := len(clients) > 1
	for _, client := range clients {
		parallelAnsible = parallelAnsible && client.detail.Ansible && client.agent == clients[0].agent
	}
	if parallelAnsible {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "ss", "-xHn").Output(); err == nil {
			sockets = out
		}
	}
	return agentClientContext(clients, sockets)
}

type agentClient struct {
	detail notifier.TouchContext
	agent  string
	inodes map[string]bool
}

// An agent handles one signing request while other workers' messages may
// still be unread. Match the agent end of each stream to the SSH client's
// inode. An empty queue alone does not distinguish two active clients.
func agentClientContext(clients []agentClient, sockets []byte) notifier.TouchContext {
	type stream struct {
		path    string
		pending bool
	}
	peers := make(map[string]stream)
	for _, line := range strings.Split(string(sockets), "\n") {
		// Netid State Recv-Q Send-Q LocalAddress Inode PeerAddress PeerInode
		f := strings.Fields(line)
		if len(f) == 8 && f[0] == "u_str" && f[1] == "ESTAB" {
			peers[f[7]] = stream{f[4], f[2] != "0" || f[3] != "0"}
		}
	}
	all, active := make(map[notifier.TouchContext]bool), make(map[notifier.TouchContext]bool)
	complete := true
	for _, client := range clients {
		all[client.detail] = true
		matched, ready := false, false
		for inode := range client.inodes {
			if peer, ok := peers[inode]; ok && peer.path == client.agent {
				matched = true
				ready = ready || !peer.pending
			}
		}
		// Missing socket data (including a missing ss binary) is inconclusive.
		complete = complete && matched
		if ready {
			active[client.detail] = true
		}
	}
	if !complete || len(active) == 0 {
		return sshAgentRequestContext(all)
	}
	result := sshAgentRequestContext(active)
	result.Estimated = len(active) == 1 && len(all) > 1
	return result
}

func sshAgentRequestContext(details map[notifier.TouchContext]bool) notifier.TouchContext {
	// Name the application only when every candidate comes from it
	app, first := "", true
	for ctx := range details {
		if first {
			app, first = ctx.App, false
		} else if ctx.App != app {
			app = ""
		}
	}
	if len(details) > 1 {
		merged := make(map[notifier.TouchContext]bool, len(details))
		for ctx := range details {
			ctx.App = app
			merged[ctx] = true
		}
		details = merged
	}
	if len(details) > 1 {
		allAnsible := true
		for ctx := range details {
			allAnsible = allAnsible && ctx.Ansible
		}
		addresses := make(map[string]bool, len(details))
		for ctx := range details {
			address := ctx.IP
			if ctx.Port != "" && !allAnsible {
				address = net.JoinHostPort(ctx.IP, ctx.Port)
			}
			addresses[address] = true
		}
		candidates := make([]string, 0, len(addresses))
		for address := range addresses {
			candidates = append(candidates, address)
		}
		separator := ", "
		if allAnsible {
			sort.Slice(candidates, func(i, j int) bool {
				left, _ := netip.ParseAddr(candidates[i])
				right, _ := netip.ParseAddr(candidates[j])
				return left.Less(right)
			})
			separator = "\n"
		} else {
			sort.Strings(candidates)
		}
		return notifier.TouchContext{SSHCandidates: strings.Join(candidates, separator), Ansible: allAnsible, App: app}
	}
	for ctx := range details {
		return ctx
	}
	return notifier.TouchContext{}
}

func sshAgentSocket(pid int) string {
	env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return ""
	}
	const prefix = "SSH_AUTH_SOCK="
	for _, entry := range strings.Split(string(env), "\x00") {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix)
		}
	}
	return ""
}

// parentPID reads the parent process ID from /proc/<pid>/stat
func parentPID(pid int) int {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// The command name is in parentheses and may contain spaces
	fields := strings.Fields(string(stat)[strings.LastIndex(string(stat), ")")+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

// hasOpenUnixSocket reports whether pid holds a connected unix stream socket,
// which is how an ssh client talks to its agent during authentication.
// Connected sockets show no path in /proc/net/unix, so any connected stream
// socket counts here. Parallel Ansible clients are checked against the
// agent socket separately.
func hasOpenUnixSocket(pid int, inodes map[string]bool) bool {
	if len(inodes) == 0 {
		return false
	}
	content, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/unix", pid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(content), "\n")[1:] {
		fields := strings.Fields(line)
		// Num RefCount Protocol Flags Type St Inode [Path]; Type 0001 is
		// SOCK_STREAM and St 03 is connected
		if len(fields) >= 7 && inodes[fields[6]] && fields[4] == "0001" && fields[5] == "03" {
			return true
		}
	}
	return false
}
