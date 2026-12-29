# Plan: Installer setzt den PATH, Geräte-Dialog führt nano mit

## Ziel

Nach `install-linux.sh` findet jede neue Shell `ssh-sync`, ohne dass ich den PATH von Hand nachtrage. Der Dialog nach „+ Gerät“ gibt vier Zeilen aus, die sich ohne Umweg abarbeiten lassen.

## Annahme

- Steht der Zielordner beim Lauf schon im PATH, ist er eingerichtet. Dann wird keine Startdatei angefasst.
- bash und zsh werden abgedeckt, unter Linux und macOS. Andere Shells (fish) bekommen einen Hinweis.

## Zwei Wege

1. **Link nach `/usr/local/bin` (nicht gewählt):** liegt überall im PATH, braucht aber sudo. Der Installer kommt bisher ohne aus.
2. **Zeile in die Startdateien (gewählt):** Die Zeile prüft selbst, ob der Ordner schon im PATH steht. Darum schadet es nicht, wenn eine Shell zwei der Dateien liest.

Welche Dateien:

- bash, Login: die erste vorhandene aus `~/.bash_profile`, `~/.bash_login`, `~/.profile`. Nur diese liest bash. Fehlen alle, entsteht `~/.profile`, nie `~/.bash_profile`, denn die würde eine spätere `~/.profile` verdecken.
- bash, interaktiv: `~/.bashrc`, wenn sie existiert oder bash die Shell des Benutzers ist.
- zsh: `.zprofile` und `.zshrc` unter `${ZDOTDIR:-$HOME}`, wenn eine davon existiert oder zsh die Shell des Benutzers ist. Nicht `.zshenv`: `/etc/zprofile` läuft danach und kann den PATH umsortieren oder neu setzen.

## Ablehnung (was ein erfahrener Kollege ablehnen würde)

- Doppelte Einträge beim zweiten Lauf, ersetzte Symlinks, überschriebener Inhalt.
- Ein unmaskierter Pfad in einer Datei, die jede Shell ausführt.
- Ein Abbruch der Installation, nur weil eine Startdatei schreibgeschützt ist.

## Nachweis

- Tests führen den erzeugten Installer mit eigenem HOME aus und starten danach neue Shells.
- Installer in Debian- und Arch-Containern als normaler Benutzer: vorher fehlt `ssh-sync`, nachher ist es da, der zweite Lauf ändert nichts.
- `go vet ./...`, `go test ./...`, shellcheck und die Portal-Tests sind grün.

## Grenze

- Windows-Installer unverändert, er setzt den Benutzer-PATH schon.
- Keine neue Version, kein Release, keine weiteren Portaltexte.
