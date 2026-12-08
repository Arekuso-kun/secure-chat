# SecureChat

SecureChat este un proiect academic pentru disciplina Securitatea avansată a sistemelor informatice (SASI). Clientul în terminal verifică legătura cu serverul TLS local și permite înregistrarea și autentificarea. Specificația proiectului se află în copia locală `docs/PROJECT_SPEC.md`.

## Cerințe pentru proba locală

Pașii au fost verificați pe Windows cu Python 3.14.5 și executabilul OpenSSL 3.6.2. Comenzile `python` și `openssl` trebuie să fie disponibile în `PATH`. Instalează dependența pentru Argon2id din rădăcina proiectului.

```powershell
python -m pip install -r requirements.txt
```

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

Pentru a verifica manual respingerea unui nume greșit, rulează aceeași probă cu `--server-name wrong.invalid`. Clientul trebuie să afișeze o eroare de verificare a certificatului și să se încheie cu codul `1`. Repetă apoi comanda validă.

## Înregistrare și autentificare

Repornește serverul dacă ai rulat versiunea anterioară. Cu serverul pornit, rulează comenzile de mai jos într-un al doilea terminal.

```powershell
python -m securechat.client register --username alice
python -m securechat.client login --username alice
```

Introdu aceeași parolă de test când este cerută de fiecare comandă. Caracterele tastate sunt ascunse. Numele de utilizator are între 3 și 32 de litere ASCII, cifre sau caractere `_`. Numele `Alice` și `alice` desemnează același cont. Parola are între 12 și 128 de caractere.

Serverul creează `accounts.sqlite3` și stochează numele și hash-ul Argon2id, care include un salt generat pentru fiecare parolă. Poți alege altă bază locală cu opțiunea `--db` a serverului. Git ignoră fișierul implicit. Înregistrarea cu un nume existent este respinsă. Autentificarea returnează același mesaj pentru o parolă greșită și un nume necunoscut.

După cinci autentificări eșuate de la aceeași adresă IP în 60 de secunde, serverul respinge autentificările de la adresa respectivă până la expirarea intervalului, calculat de la prima încercare eșuată. Limita se aplică și când clientul se reconectează. Contorul este în memorie și se resetează la repornirea serverului.

Identitatea autentificată rămâne asociată conexiunii TLS până la închiderea ei. Clientul în terminal închide conexiunea când termină comanda, iar serverul procesează conexiunile pe rând în această etapă. Oprește serverul cu `Ctrl+C`.

## Protocol și verificări

Fiecare mesaj este un obiect JSON UTF-8. Primii patru octeți codifică lungimea corpului în ordinea de rețea, iar corpul are cel mult 64 KiB. Serverul răspunde cu `pong` la `ping`. Clientul verifică lanțul de încredere folosind CA-ul indicat și validează identitatea serverului din SAN. Versiunea minimă este TLS 1.3 dacă Python o suportă, respectiv TLS 1.2 dacă biblioteca TLS din Python nu suportă TLS 1.3.

Cererile `register` și `login` conțin câmpurile `type`, `username` și `password`. Serverul răspunde printr-un obiect de tip `auth_result` cu rezultatul în `status`. Clientul trimite cererile după stabilirea și validarea conexiunii TLS.

```powershell
python -m unittest discover -s tests -v
```

Cele 17 teste au trecut în mediul local. Ele acoperă validarea TLS, protocolul de mesaje, înregistrarea, autentificarea, respingerea numelor duplicate și a credențialelor greșite, salturile distincte și limitarea încercărilor inclusiv după reconectare. Testele TLS folosesc certificate și conturi sintetice și necesită OpenSSL și acces la `127.0.0.1`.

Mesageria între doi clienți, interfața grafică și demonstrația Wireshark fac parte din etapele următoare.
