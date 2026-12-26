# Plan: Hosts mit Domaenen-Benutzer schreiben, verworfene Hosts melden

## Ziel

Hosts mit einem Benutzer der Form `DOMAENE\name` landen in der verwalteten Config. Jeder Host, den die Pruefung verwirft, erscheint als Warnung mit Alias und Grund. Die gemeldete Host-Zahl ist die der geschriebenen Hosts.

## Befund (Ursache)

- `internal/sshconfig/sshconfig.go`, `renderConfigBlock`: Ein Host, den `ValidateHost` oder `NormalizeExtra` ablehnt, wird mit `continue` uebergangen, der Grund geht verloren.
- `internal/sshconfig/validate.go`, `userPattern`: erlaubt `name` und `name@domain`, keinen Backslash.
- `internal/agentsync/pull.go`: `PullResult.Hosts` ist `len(bundle.Hosts)`, also der Bestand am Server.

## Annahme

- Gespeichert sind beide Schreibweisen, `DOMAENE\name` und `DOMAENE\\name` (aus einer ssh_config uebernommen, wo `\\` fuer einen Backslash steht).
- Hosts, die lokal schon definiert sind, zaehlen nicht als geschrieben. Dafuer gibt es bereits eine Plan-Zeile.

## Zwei Wege

1. **Nur `userPattern` erweitern (nicht gewaehlt):** Der naechste abgelehnte Host fehlt wieder ohne Meldung.
2. **Muster erweitern und `renderConfigBlock` die abgelehnten Hosts zurueckgeben lassen (gewaehlt):** Die Warnung entsteht dort, wo verworfen wird, nicht in einer zweiten Pruefung, die davon abweichen kann.

In die Config kommt immer ein einzelner Backslash. OpenSSH laesst ihn vor einem gewoehnlichen Zeichen stehen, `\\` loesen dagegen nur neuere Fassungen auf. Die gespeicherten Daten bleiben unveraendert.

## Ablehnung (was ein erfahrener Kollege ablehnen wuerde)

- Eine Lockerung, die Leerzeichen, Anfuehrungszeichen, Zeilenumbrueche oder einen Backslash am Ende durchlaesst.
- Ungefilterte Steuerzeichen aus Serverdaten in einer Warnung, die im Terminal landet.
- Echte Host-, Domaenen- oder Benutzernamen in Tests.

## Nachweis

- Neuer Test: vorher rot, nachher gruen (Domaenen-Benutzer geschrieben, verworfener Host gemeldet, Host-Zahl stimmt).
- `go vet ./...`, `go test ./...`, gofmt und der Windows-Build von `cmd/agent` sind gruen.
- `ssh -G` liest aus der erzeugten Config `DOMAENE\name`.

## Grenze

- Die Liste erlaubter Zusatzzeilen bleibt, wie sie ist.
- Kein Umbenennen von Geraeten, keine neue Version, keine Aenderung am Portal, an `go.mod` oder am Dockerfile.
