# SecureChat

SecureChat este un proiect academic pentru disciplina Securitatea avansată a sistemelor informatice (SASI). Prima etapă verifică schimbul unui mesaj de probă între un client în terminal și un server TLS local. Cerințele aplicației de chat sunt în [specificația proiectului](PROJECT_SPEC.md).

## Cerințe pentru proba locală

Pașii au fost verificați pe Windows cu Python 3.14.5 și executabilul OpenSSL 3.6.2. Comenzile `python` și `openssl` trebuie să fie disponibile în `PATH`. Proba și testele folosesc biblioteca standard Python.

## Generarea certificatelor

Din rădăcina proiectului, rulează comanda de mai jos. Scriptul creează directorul `certs/` și emite certificatul de server cu numele `localhost` și adresa `127.0.0.1` în extensia SAN. Pentru o nouă serie de certificate, alege un director nou cu `--output` și actualizează căile folosite de server și client.

```powershell
python scripts/generate_lab_certs.py
```

Serverul folosește `server.pem` și `server.key`. Clientul primește doar certificatul public al CA, `ca.pem`. Păstrează `ca.key` local, la persoana care emite certificatele. Git ignoră directorul `certs/` și fișierele `.key` și `.pem`.

## Rularea probei

Pornește serverul în primul terminal. Implicit, acesta ascultă pe `127.0.0.1:8443`.

```powershell
python -m securechat.server
```

Rulează clientul în al doilea terminal. Clientul folosește `certs/ca.pem`, verifică numele `localhost` din SAN și afișează versiunea și suita TLS negociate după primirea răspunsului.

```powershell
python -m securechat.client
```

Pentru a verifica manual respingerea unui nume greșit, rulează aceeași probă cu `--server-name wrong.invalid`. Clientul trebuie să afișeze o eroare de verificare a certificatului și să se încheie cu codul `1`. Repetă apoi comanda validă. Oprește serverul cu `Ctrl+C`.

## Protocol și verificări

Fiecare mesaj este un obiect JSON UTF-8. Primii patru octeți codifică lungimea corpului în ordinea de rețea, iar corpul are cel mult 64 KiB. Serverul răspunde cu `pong` la `ping`. Clientul verifică lanțul de încredere folosind CA-ul indicat și validează identitatea serverului din SAN. Versiunea minimă este TLS 1.3 dacă Python o suportă, respectiv TLS 1.2 dacă biblioteca TLS din Python nu suportă TLS 1.3.

```powershell
python -m unittest discover -s tests -v
```

Cele 10 teste au trecut în mediul local. Ele acoperă conexiunea pentru ambele identități din SAN, respingerea unei CA neîncrezute și a unui nume greșit, cadrele fragmentate și consecutive, Unicode, deconectarea și cadrele invalide. Proba din terminal a negociat `TLSv1.3` cu `TLS_AES_256_GCM_SHA384`, iar serverul a acceptat o conexiune validă după respingerea numelui greșit. Testele TLS necesită OpenSSL și acces la `127.0.0.1`.

Autentificarea, mesageria între doi clienți, interfața grafică și demonstrația Wireshark fac parte din etapele următoare.
