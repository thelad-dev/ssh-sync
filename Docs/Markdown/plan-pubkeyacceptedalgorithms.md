# Plan: PubkeyAcceptedAlgorithms je Host zulassen

## Ziel

Ein Host mit der Zusatzzeile `PubkeyAcceptedAlgorithms` landet in der verwalteten Config, statt mit einer Warnung zu entfallen. Gebraucht wird das fuer aeltere Geraete, die nur `ssh-rsa` als Signatur annehmen.

## Annahme

- Ein ungueltiger Wert in einem einzigen Host-Block macht die ganze Config unbrauchbar: ssh bricht mit `Bad key types` fuer jeden Host ab.
- OpenSSH vor 8.5 kennt nur `PubkeyAcceptedKeyTypes` und bricht bei der neuen Schreibweise mit `Bad configuration option` ab. Neuere Fassungen nehmen den alten Namen weiter als Alias (geprueft mit 8.2, 9.2 und 10.0).

## Zwei Wege

1. **Wert per Zeichenmuster pruefen, Zeile unveraendert schreiben (nicht gewaehlt):** Ein Tippfehler wie `+ssh-rsaa` passt auf das Muster und legt ssh auf jedem Geraet lahm, ein aelteres OpenSSH scheitert schon am Namen der Direktive.
2. **Feste Liste von Algorithmusnamen, in der Config der alte Direktivenname (gewaehlt):** Portal, Import und Agent lehnen Unbekanntes ab, die Config bleibt auch fuer OpenSSH vor 8.5 lesbar. Gespeichert und in der Portal-Vorschau gezeigt wird weiter die neue Schreibweise.

Einschraenkung: Das Vorzeichen `^` kennt OpenSSH 7.9 noch nicht, `-` fehlt in 7.4. Dort bricht ssh bei einem solchen Wert ab, `+` geht ueberall.

Nicht in der Liste: `ssh-dss` (in OpenSSH 10 entfernt), `sk-*` (fehlt in Builds ohne Security-Key-Unterstuetzung), Zertifikatsnamen und Platzhalter.

## Ablehnung (was ein erfahrener Kollege ablehnen wuerde)

- Leerzeichen, Kommentar, Platzhalter, leere Listenglieder oder ein Vorzeichen mitten in der Liste.
- Weitere Direktiven, die nebenbei erlaubt werden.

## Nachweis

- Neue Tests: vorher rot, nachher gruen. `ssh -G` liest die erzeugte Config und zeigt `ssh-rsa` nur beim betroffenen Host.
- `go vet ./...`, `go test ./...`, gofmt und der Windows-Build von `cmd/agent` sind gruen.

## Grenze

- Alle anderen Zusatzzeilen verhalten sich wie bisher.
- Keine Aenderung an Portal-Oberflaeche, Datenbank, `go.mod` oder Dockerfile.
