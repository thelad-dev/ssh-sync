# Plan: Rechte von config.json selbst einschränken

## Ziel

`config.json` enthält das Geräte-Token. Mit `mkdir`, `nano`, `unlock`, `enable --now` entsteht sie bei umask 022 mit 644. Der Agent soll sie beim Laden auf 600 setzen, die vier Zeilen bleiben, wie sie sind.

## Annahme

- Zu weit heißt: Gruppe oder andere haben irgendein Recht. Eine strengere Datei (etwa 400) bleibt unverändert.
- Ist `config.json` ein Link, zählt die Zieldatei, denn dort steht das Token. Der Link selbst bleibt bestehen.

## Zwei Wege

1. **`privfile.Restrict` auf allen Systemen (nicht gewählt):** Unter Windows darf der Dienst unter einem anderen Konto laufen und die Config im Profil des Inhabers lesen. Ein Aufruf durch den Inhaber würde diesem Konto den Zugriff nehmen. Im üblichen Profil haben ohnehin nur Inhaber, SYSTEM und Administratoren Zugriff.
2. **`privfile.Restrict` nur unter Linux und macOS (gewählt):** in `Load` vor dem Lesen und in `Save` vor dem Schreiben, damit ein neues Token nie in einer offenen Datei landet.

## Ablehnung (was ein erfahrener Kollege ablehnen würde)

- Abbruch, nur weil sich das Recht nicht setzen lässt.
- `chmod` auf etwas, das keine normale Datei ist (`--config /dev/...`).
- Ein Token in Warnung oder Testausgabe.

## Nachweis

- Tests in `internal/agentconfig`, dazu `go vet ./...` und `go test ./...`.
- Agent im Container mit erfundener Config: vorher 644, nachher 600, der zweite Lauf ändert nichts.

## Grenze

- Keine Ordnerrechte, keine anderen Dateien, keine Änderung unter Windows, keine neue Version.
