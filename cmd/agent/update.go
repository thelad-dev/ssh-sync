package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/thelad-dev/ssh-sync/internal/agentconfig"
	"github.com/thelad-dev/ssh-sync/internal/agentservice"
	"github.com/thelad-dev/ssh-sync/internal/client"
	"github.com/thelad-dev/ssh-sync/internal/selfupdate"
)

func runUpdate(cfgPath string, args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	server := fs.String("server", "", "API-URL (leer = aus config.json oder SSH_SYNC_URL)")
	dest := fs.String("dest", "", "Zielpfad (Standard: aktuelles ssh-sync Binary)")
	noRestart := fs.Bool("no-restart", false, "Daemon/Scheduled Task nicht neu starten")
	insecure := fs.Bool("insecure", false, "http:// ausserhalb Loopback erlauben (unsicher)")
	allowDowngrade := fs.Bool("allow-downgrade", false, "auch gleiche oder aeltere Manifest-Version erlauben")
	accessID := fs.String("access-client-id", "", "Cloudflare Access Service Token ID")
	accessSecret := fs.String("access-client-secret", "", "Cloudflare Access Service Token Secret")
	_ = fs.Parse(args)

	stopped := false
	if !*noRestart {
		stopped = stopAgentServiceForUpdate()
	}
	// Nach einem Fehlschlag läuft der Dienst wieder, wenn dieser Lauf ihn gestoppt hat.
	fail := func(code int) {
		if stopped {
			restoreAgentService()
		}
		os.Exit(code)
	}

	if ran, code := maybeReexecUpdate(*dest, args); ran {
		if code != 0 {
			fail(code)
		}
		os.Exit(0)
	}

	serverURL := *server
	if serverURL == "" {
		serverURL = os.Getenv("SSH_SYNC_URL")
	}
	if serverURL == "" {
		if cfg, err := agentconfig.Load(cfgPath); err == nil {
			serverURL = cfg.ServerURL
		}
	}
	if serverURL == "" {
		fmt.Fprintln(os.Stderr, "Server-URL fehlt  -  config.json, SSH_SYNC_URL oder --server setzen")
		fail(1)
	}

	api := client.New(serverURL, "")
	applyCloudflareAccess(api, cfgPath, *accessID, *accessSecret)

	result, err := selfupdate.Apply(selfupdate.Options{
		ServerURL:          serverURL,
		AccessClientID:     api.AccessClientID,
		AccessClientSecret: api.AccessClientSecret,
		DestPath:           *dest,
		Insecure:           *insecure,
		AllowDowngrade:     *allowDowngrade,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Update fehlgeschlagen: %v\n", err)
		if result != nil && result.RolledBack {
			fmt.Fprintln(os.Stderr, "Vorheriges Binary wurde wiederhergestellt.")
		}
		if runtime.GOOS == "windows" {
			fmt.Fprintln(os.Stderr, "Tipp: ssh-sync update --no-restart  oder  ssh-sync service status")
		} else {
			fmt.Fprintln(os.Stderr, "Tipp: ssh-sync update --no-restart")
			fmt.Fprintln(os.Stderr, "      cp ~/.local/bin/ssh-sync /tmp/ssh-sync && /tmp/ssh-sync update")
		}
		fail(1)
	}

	fmt.Printf("Aktualisiert: %s → %s (%d Bytes, Version %s)\n", result.Asset, result.DestPath, result.Bytes, result.Version)

	if !*noRestart {
		startAgentServiceForUpdate()
	}
}

func stopAgentServiceForUpdate() bool {
	res, err := agentservice.Stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Dienst stoppen fehlgeschlagen: %v\n", err)
		if res.Changed {
			restoreAgentService()
		}
		os.Exit(1)
	}
	if res.Changed {
		fmt.Printf("Dienst gestoppt (%s)\n", res.Method)
	}
	return res.Changed
}

// restoreAgentService versucht es mehrmals: unter Windows kehrt "sc stop" zurück,
// bevor der Dienst wirklich steht, und ein sofortiges "sc start" scheitert dann.
func restoreAgentService() {
	var err error
	for i := 0; i < 15; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		var res agentservice.Result
		if res, err = agentservice.Start(); err == nil {
			if res.Changed {
				fmt.Printf("Dienst wieder gestartet (%s)\n", res.Method)
			} else {
				fmt.Fprintln(os.Stderr, "Dienst läuft nicht, bitte von Hand starten: ssh-sync daemon")
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "Dienst läuft nicht, bitte von Hand starten: %v\n", err)
}

func startAgentServiceForUpdate() {
	res, err := agentservice.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Dienst starten fehlgeschlagen: %v\n", err)
		os.Exit(1)
	}
	if res.Changed {
		fmt.Printf("Dienst gestartet (%s)\n", res.Method)
	}
}
