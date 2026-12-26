# Plan: Portal liefert Manifest und Sigstore-Bundle für ssh-sync update

- Annahme: `ssh-sync update` holt Manifest, Bundle und Binary vom Portal unter `/downloads/`. Die Hashes im signierten Manifest passen nur zu den Release-Dateien, nicht zu den Binaries, die das Image selbst baut.
- Zwei Wege: (A) Das Portal gibt das Bundle frei, und beim Ausrollen werden die geprüften Release-Dateien nur lesend nach `/app/downloads` eingehängt. (B) Das Image lädt die Release-Dateien beim Bau von GitHub. Ich nehme A: eine Zeile Code, das Image bleibt ohne veröffentlichtes Release baubar, und die Prüfung mit Cosign liegt vor dem Einhängen. B bleibt liegen, weil jeder Bau dann an einem fertigen Release hängt.
- Ablehnung: weitere Dateien freigeben; die Prüfung im Client lockern; ein Manifest neben Binaries legen, zu denen es nicht gehört.
- Nachweis: neuer Test in `internal/api` vorher rot, nachher grün; Update von v0.1.10 auf v0.1.11 gegen eine Wegwerf-Instanz mit echter Signatur läuft durch; ein verändertes Binary, ein verändertes Manifest und ein verändertes Bundle werden abgelehnt.
- Grenze: `internal/selfupdate`, `internal/releaseverify` und `cmd/agent` bleiben unverändert.
