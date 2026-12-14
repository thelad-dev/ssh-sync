# Plan: Windows-Rechte fuer Schluesseldateien, die ssh-sync schreibt

## Ziel

Unter Windows legt ssh-sync private Schluesseldateien (und die SSH-Config samt Sicherungen) so an bzw. korrigiert sie so, dass OpenSSH sie akzeptiert: Vererbung aus, nur Profilinhaber, SYSTEM und Administratoren. Bereits vorhandene fehlerhafte Dateien werden beim naechsten Lauf idempotent korrigiert; misslingt das, steht eine Warnung im Lauf.

## Befund (Ursache)

- `internal/sshconfig/sshconfig.go`: `writePrivateKey` schreibt mit `os.WriteFile(..., 0o600)`, danach `chmodPrivate`, das unter Windows sofort `nil` liefert. `os.WriteFile`/`os.Chmod` aendern unter Windows keine ACL (nur das Read-only-Attribut).
- Damit erbt jede neu angelegte Datei die ACL des Ordners `.ssh`. Beleg vom betroffenen Rechner: der Ordner hatte vererbte `(I)(OI)(CI)(F)`-Eintraege fuer SYSTEM, Administratoren, den Profilinhaber und ein zweites Konto (das Konto, unter dem ssh-sync bzw. die Einrichtung lief); die Schluesseldatei hatte dieselben vier als `(I)(F)`, nichts explizit. OpenSSH (Windows, `check_secure_file_permission`) erlaubt nur Eintraege fuer SYSTEM, Administratoren und den Benutzer, der `ssh` ausfuehrt, und meldet sonst "Bad permissions ... too open ... private key will be ignored".
- Dasselbe Muster: Config (`Apply`, `os.WriteFile(configPath, ...)`), Config-Sicherungen (`writeTimestampedConfigBackup`), `cmd/agent/keygen.go` `writeLocalKeypair` (privater Schluessel), `internal/agentpurge/purge.go` `backupManaged` (Kopien der privaten Schluessel und `config.managed`) und das Neuschreiben der Config beim Purge.
- Bestehende, unveraenderte Schluessel (`Write=false`) werden heute gar nicht angefasst, also auch nie korrigiert.
- Der Agent kann unter einem anderen Konto laufen als der Profilinhaber (Dienstkonto aus `defaultWindowsServiceUser`, `ssh_dir`/`--config` zeigen ins fremde Profil). Dann gehoert eine neu angelegte Datei diesem Konto bzw. den Administratoren.

## Annahme

- Der Profilinhaber ist das Konto, in dessen Profil die Datei liegt; massgeblich ist `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>\ProfileImagePath` (laengster Praefix-Treffer, Gross/Klein egal, Umgebungsvariablen expandiert). Liegt die Datei in keinem Profil, gilt das Konto des laufenden Prozesses.
- Erlaubte Besitzer (wie OpenSSH): Profilinhaber, SYSTEM (`S-1-5-18`), Administratoren (`S-1-5-32-544`).
- SSH-Config und Config-Sicherungen fallen unter dieselbe Regel: OpenSSH prueft `~/.ssh/config` unter Windows ebenso ("Bad owner or permissions").
- Der Ordner `.ssh` wird nicht angefasst.
- Die Dateien `*.pub`, `config.json` des Agents, `.master-key` und das verschluesselte Backup-Export sind nicht Teil dieser Aenderung (OpenSSH prueft sie nicht; `.master-key`/`config.json` werden als eigener Befund gemeldet).

## Zwei Wege

1. **icacls aus dem Auftrag (nicht gewaehlt):** `icacls <datei> /inheritance:r /grant:r *<SID>:F *S-1-5-18:F *S-1-5-32-544:F` plus `/remove` je fremdem Eintrag und `/setowner`. Mehrere externe Aufrufe, nicht atomar; das Erkennen fremder Eintraege fuer die idempotente Pruefung muesste die lokalisierte icacls-Ausgabe parsen.
2. **Win32-API ueber `golang.org/x/sys/windows` (gewaehlt):** Sicherheitsbeschreibung lesen (`GetNamedSecurityInfo`: Besitzer, DACL, Kontrollbits), mit einer reinen Funktion pruefen, ob sie OpenSSH genuegt, und wenn nicht in einem Aufruf (`SetNamedSecurityInfo` mit `DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION`, bei falschem Besitzer zusaetzlich `OWNER_SECURITY_INFORMATION`) eine geschuetzte DACL aus SDDL `D:P(A;;FA;;;<Profilinhaber-SID>)(A;;FA;;;SY)(A;;FA;;;BA)` setzen. Atomar, keine Ausgabe-Parserei, keine Lokalisierung, kein Fremdprozess. `golang.org/x/sys` ist schon (indirekt) im Modul; wird direkte Abhaengigkeit.

## Umsetzung

- Neues Paket `internal/privfile`:
  - plattformneutral und unter Linux testbar: `ProfileOwner(path string, profiles map[string]string, processSID string) string` (laengster Praefix, Pfadgrenze beachten: `C:\Users\ab` ist kein Praefix von `C:\Users\abc\...`), `Compliant(info SecurityInfo, ownerSID string) bool` (DACL geschuetzt; Besitzer in erlaubter Menge; jeder Allow-Eintrag gehoert Profilinhaber/SYSTEM/Administratoren; Profilinhaber hat einen Allow-Eintrag; Deny-Eintraege werden ignoriert), `DACLSDDL(ownerSID string) string`.
  - `Restrict(path string) error`: Unix `os.Chmod(path, 0o600)` (bisheriges Verhalten); Windows wie oben, nur wenn nicht schon konform.
  - `Ensure(path string, dryRun bool) (changed bool, err error)`: idempotent; Unix no-op (`false, nil`), Windows prueft und korrigiert (im Trockenlauf nur pruefen).
  - Windows-Besitzerwechsel auf ein fremdes Konto braucht `SeRestorePrivilege`: einmal best-effort im Prozess-Token aktivieren; scheitert der Besitzerwechsel, Fehler zurueck (wird zur Warnung).
  - Aussperr-Schutz: Laeuft der Prozess weder als Profilinhaber noch mit wirksamer Administratoren-Mitgliedschaft (`Token.IsMember(BA)`), wird nicht eingeschraenkt, sondern ein Fehler geliefert, der sagt, dass der Agent sonst den Zugriff verliert und unter dem Profilinhaber oder einem Administratorkonto laufen muss. Grund: sonst liest der naechste Lauf den Schluessel nicht mehr, haelt ihn fuer abweichend und legt `*.ssh-sync`-Ausweichdateien an.
- `internal/sshconfig/sshconfig.go` `Apply`: nach Schluesseln und Config fuer jeden Pfad in `KeyPaths`, die Config (falls vorhanden) und die gerade geschriebene Sicherung `privfile.Ensure(path, dry)` aufrufen; `changed` → Plan-Zeile `rechte <name>: korrigiert (nur Profilinhaber, SYSTEM, Administratoren)` (Trockenlauf: `wuerde korrigiert`), Fehler → Warnung `WARNUNG: Rechte von <pfad> nicht korrigiert: <fehler> - OpenSSH ignoriert die Datei sonst`. Ein Fehler bricht `Apply` nicht ab. `chmodPrivate` wird durch `privfile.Restrict` (Unix) bzw. die Ensure-Stufe (Windows) ersetzt, ohne das Unix-Verhalten zu aendern.
- `cmd/agent/keygen.go` `writeLocalKeypair` und `internal/agentpurge/purge.go` (Schluessel-Kopien, `config.managed`, neu geschriebene Config): nach dem Schreiben `privfile.Restrict`; Fehler wie bisher zurueckgeben.
- Kein Anfassen des Ordners `.ssh`, keine Aenderung an Windows-Dienst, Installer oder Portal.

## Ablehnung (was ein erfahrener Kollege ablehnen wuerde)

- Parsen lokalisierter icacls-Ausgabe oder ein mehrstufiger, nicht atomarer Rechte-Umbau.
- Korrektur nur fuer neu geschriebene Dateien (bestehende bleiben kaputt).
- Ein Rechtefehler, der den ganzen Abgleich abbricht, statt gemeldet zu werden.
- Einschraenken, das den laufenden Agent aussperrt und beim naechsten Lauf Ausweichdateien erzeugt.
- Aenderung am Ordner `.ssh` oder an Dateien, die ssh-sync nicht verwaltet.
- Konto-, Rechner- oder Firmennamen aus dem Beispiel in Code, Tests, Commit oder PR.

## Nachweis

- `go vet ./...` und `go test ./...` (Go >= 1.26, hier `/usr/local/go/bin/go`) gruen.
- Neue reine Tests in `internal/privfile` (Linux): Profil-Zuordnung (laengster Praefix, Pfadgrenze, Gross/Klein, Rueckfall Prozesskonto), `Compliant` (vererbte Eintraege, fremdes Konto, fremder Besitzer, fehlender Profilinhaber, Deny-Eintrag, konform), SDDL-Text.
- Windows-Test `internal/privfile/privfile_windows_test.go`: Temp-Datei mit zusaetzlichem Allow-Eintrag fuer `S-1-5-32-545` (Benutzer) und vererbter DACL → `Ensure` korrigiert (`changed=true`), danach nur noch Profilinhaber/SYSTEM/Administratoren, geschuetzt; zweiter Aufruf `changed=false`.
- CI: neuer Job `windows-latest`, der `go test ./internal/privfile/...` ausfuehrt (sonst laeuft der Windows-Test nirgends).
- Cross-Build `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/agent` und `GOOS=windows go vet ./internal/privfile/... ./internal/sshconfig/...` gruen.

## Grenze

- Nicht angefasst: Ordner `.ssh` und dessen ACL, `*.pub`, Agent-`config.json`, `.master-key`, verschluesselte Backup-Exporte, Windows-Dienst/Installer, Portal, Linux-/macOS-Verhalten ausser dem Verschieben von `chmod 0600` in `privfile.Restrict`.
- Keine Aenderung an der Kollisions- und Fingerabdruck-Logik in `planPrivateKey`.
