package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	log "github.com/sirupsen/logrus"

	"github.com/maximbaz/yubikey-touch-detector/notifier"
)

// Override with -ldflags "-X main.version=xxx" when compiling not from a git-archive tarball
var version = "$Format:%(describe)$"

func main() {
	// Built-in touch dialog, e.g. launched through --exec-command so the
	// dialog ships with the installed binary instead of a user script
	if len(os.Args) > 1 && os.Args[1] == "popup" {
		showPopup(os.Args[2:])
		return
	}

	truthyValues := map[string]bool{"true": true, "yes": true, "1": true}

	envVerbose := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_VERBOSE"))]
	envNotify := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_NOTIFY"))]
	envLibnotify := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_LIBNOTIFY"))]
	envStdout := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_STDOUT"))]
	envNosocket := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_NOSOCKET"))]
	envDbus := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_DBUS"))]
	envPopup := truthyValues[strings.ToLower(os.Getenv("YUBIKEY_TOUCH_DETECTOR_POPUP"))]
	notificationTitle := notifier.DefaultNotificationTitle
	if value, found := os.LookupEnv("YUBIKEY_TOUCH_DETECTOR_NOTIFY_TITLE"); found {
		notificationTitle = value
	}
	notificationBody := notifier.DefaultNotificationBody
	if value, found := os.LookupEnv("YUBIKEY_TOUCH_DETECTOR_NOTIFY_BODY"); found {
		notificationBody = value
	}
	popupPosition := notifier.DefaultPopupPosition
	if value, found := os.LookupEnv("YUBIKEY_TOUCH_DETECTOR_POPUP_POSITION"); found {
		popupPosition = value
	}
	notificationUrgency := notifier.DefaultNotificationUrgency
	if value, found := os.LookupEnv("YUBIKEY_TOUCH_DETECTOR_NOTIFY_URGENCY"); found {
		notificationUrgency = value
	}
	details := notifier.DetailsTemplates{
		SSH:      os.Getenv("YUBIKEY_TOUCH_DETECTOR_SSH_DETAILS"),
		Ansible:  os.Getenv("YUBIKEY_TOUCH_DETECTOR_ANSIBLE_DETAILS"),
		App:      os.Getenv("YUBIKEY_TOUCH_DETECTOR_APP_DETAILS"),
		Override: os.Getenv("YUBIKEY_TOUCH_DETECTOR_DETAILS_TEMPLATE"),
	}
	if details.SSH == "" {
		details.SSH = notifier.DefaultSSHDetails
	}
	if details.Ansible == "" {
		details.Ansible = notifier.DefaultAnsibleDetails
	}
	if details.App == "" {
		details.App = notifier.DefaultAppDetails
	}

	var version bool
	var verbose bool
	var desktopNotify bool
	var stdout bool
	var nosocket bool
	var dbus bool
	var popup bool

	flag.BoolVar(&version, "version", false, "print version and exit")
	flag.BoolVar(&verbose, "v", envVerbose, "enable debug logging")
	flag.BoolVar(&desktopNotify, "notify", envNotify || envLibnotify, "show desktop notifications")
	flag.BoolVar(&desktopNotify, "libnotify", envNotify || envLibnotify, "deprecated alias for --notify")
	flag.StringVar(&notificationTitle, "notify-title", notificationTitle, "desktop notification title template")
	flag.StringVar(&notificationBody, "notify-body", notificationBody, "desktop notification body template")
	flag.StringVar(&notificationUrgency, "notify-urgency", notificationUrgency, "desktop notification urgency: low, normal, or critical")
	flag.StringVar(&details.SSH, "ssh-details", details.SSH, "describe an ssh request. Fields: {{.Target}} (user@host), {{.Address}} (ip:port), {{.App}} (e.g. Cursor), {{.FromApp}} (\"from <App>\" or empty), {{.User}}, {{.Host}}, {{.IP}}, {{.Port}}")
	flag.StringVar(&details.Ansible, "ansible-details", details.Ansible, "describe ssh requests from ansible. Fields: {{.Target}} (compact summary), {{.Hosts}} (full list)")
	flag.StringVar(&details.App, "app-details", details.App, "describe a request from any other program. Fields: {{.Requester}} (e.g. \"git via gpg\" or \"PID 1234\"), {{.Process}}, {{.PID}}, {{.Via}}")
	flag.StringVar(&details.Override, "details-template", details.Override, "advanced: describe every request with this one template instead, using any of the fields above and {{.Ansible}}")
	flag.BoolVar(&stdout, "stdout", envStdout, "print notifications to stdout")
	flag.BoolVar(&nosocket, "no-socket", envNosocket, "disable unix socket notifier")
	flag.BoolVar(&dbus, "dbus", envDbus, "enable dbus server for IPC")
	flag.BoolVar(&popup, "popup", envPopup, "show the built-in touch dialog while a touch is required (Linux only)")
	flag.StringVar(&popupPosition, "popup-position", popupPosition, "where to show the touch dialog: "+strings.Join(notifier.PopupPositions, ", "))
	flag.Parse()

	if err := notifier.SetDetailsTemplates(details); err != nil {
		log.Fatal(err)
	}
	if err := notifier.ValidatePopupPosition(popupPosition); err != nil {
		log.Fatal(err)
	}

	if version {
		fmt.Println("YubiKey touch detector version:", appVersion())
		os.Exit(0)
	}

	if verbose {
		log.SetLevel(log.DebugLevel)
	}

	log.SetFormatter(&log.TextFormatter{FullTimestamp: true})
	libnotifyFlagUsed := false
	flag.Visit(func(value *flag.Flag) {
		libnotifyFlagUsed = libnotifyFlagUsed || value.Name == "libnotify"
	})
	if libnotifyFlagUsed || envLibnotify {
		log.Warn("--libnotify and YUBIKEY_TOUCH_DETECTOR_LIBNOTIFY are deprecated; use --notify or YUBIKEY_TOUCH_DETECTOR_NOTIFY")
	}
	log.Debug("Starting YubiKey touch detector")

	exits := &sync.Map{}
	go setupExitSignalWatch(exits)

	notifiers := &sync.Map{}

	if verbose {
		go notifier.SetupDebugNotifier(notifiers)
	}
	if !nosocket {
		go notifier.SetupUnixSocketNotifier(notifiers, exits)
	}
	if desktopNotify {
		go notifier.SetupDesktopNotifier(notifiers, notificationTitle, notificationBody, notificationUrgency)
	}
	if stdout {
		go notifier.SetupStdoutNotifier(notifiers)
	}
	if dbus {
		go notifier.SetupDbusNotifier(notifiers)
	}
	if popup {
		go notifier.SetupPopupNotifier(notifiers, popupPosition)
	}

	initDetectors(notifiers, exits)

	wait := make(chan bool)
	<-wait
}

func setupExitSignalWatch(exits *sync.Map) {
	exitSignal := make(chan os.Signal, 1)
	signal.Notify(exitSignal, os.Interrupt, syscall.SIGTERM)

	<-exitSignal
	println()

	exits.Range(func(_, v interface{}) bool {
		exit := v.(chan bool)
		exit <- true // Notify exit watcher
		<-exit       // Wait for confirmation
		return true
	})

	log.Debug("Stopping YubiKey touch detector")
	os.Exit(0)
}

func appVersion() string {
	if strings.HasPrefix(version, "$") {
		return "unknown"
	}
	return version
}
