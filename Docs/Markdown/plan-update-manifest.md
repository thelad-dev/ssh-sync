# Plan: ssh-sync update über das Portal lauffähig machen

- Annahme: `ssh-sync update` holt Manifest, Bundle und Binary vom Portal unter `/downloads/`. Die Hashes im signierten Manifest passen nur zu den Release-Dateien, nicht zu den Binaries, die das Image selbst baut. Außerdem schreibt `mkmanifest` das Feld `artifacts`, der Client liest `assets`; die Manifeste bis v0.1.11 lehnt er deshalb nach bestandener Signaturprüfung ab.
- Zwei Wege für die Auslieferung: (A) Das Portal gibt das Bundle frei, und beim Ausrollen werden die geprüften Release-Dateien nur lesend nach `/app/downloads` eingehängt. (B) Das Image lädt die Release-Dateien beim Bau von GitHub. Ich nehme A: das Image bleibt ohne veröffentlichtes Release baubar, und die Prüfung mit Cosign liegt vor dem Einhängen.
- Zwei Wege für das Feld: (A) `mkmanifest` schreibt `assets`. (B) Der Client liest `artifacts`. Ich nehme A: der Client bleibt unverändert, und schon installierte Agenten können das nächste Release lesen.
- Ablehnung: weitere Dateien freigeben; die Prüfung im Client lockern; ein Manifest neben Binaries legen, zu denen es nicht gehört.
- Nachweis: Tests in `internal/api` und `cmd/mkmanifest` vorher rot, nachher grün. Am Entwurf von v0.1.12, vor dem Veröffentlichen: Update von einer älteren Version gegen eine Wegwerf-Instanz mit echter Signatur läuft durch, ein verändertes Binary, Manifest oder Bundle wird abgelehnt.
- Grenze: `internal/selfupdate`, `internal/releaseverify` und `cmd/agent` bleiben unverändert.
