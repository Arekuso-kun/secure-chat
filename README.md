# SecureChat

SecureChat este un proiect academic pentru disciplina Securitatea avansată a sistemelor informatice (SASI). Doi utilizatori înregistrați pot schimba mesaje în timp real din terminal, prin serverul TLS local. Specificația proiectului se află în copia locală `docs/PROJECT_SPEC.md`.

## Cerințe pentru proba locală

Ai nevoie de Python 3.13 sau mai nou și OpenSSL în `PATH`. Pașii au fost verificați pe Windows cu Python 3.14.5 și OpenSSL 3.6.2. Instalează dependența pentru Argon2id din rădăcina proiectului.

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

## Mesagerie între doi clienți

Lasă serverul pornit și înregistrează conturile `alice` și `bob` dacă e prima dată când le folosești.

```powershell
python -m securechat.client register --username alice
python -m securechat.client register --username bob
```

Deschide câte un terminal pentru fiecare utilizator și rulează prima comandă în terminalul lui Alice și a doua în cel al lui Bob.

```powershell
python -m securechat.client chat --username alice --to bob
python -m securechat.client chat --username bob --to alice
```

Fiecare comandă `chat` cere parola contului și păstrează conexiunea TLS deschisă după autentificare. După ce ambii clienți sunt conectați, scrie un mesaj și apasă Enter. Mesajul apare în celălalt terminal cu numele expeditorului. Limita este de 2.000 de caractere pe mesaj.

Scrie `/quit` pentru a închide o sesiune. Dacă trimiți un mesaj după ieșirea destinatarului, clientul afișează „Destinatarul nu este conectat.” Destinatarul poate reveni cu aceeași comandă `chat`. Fiecare cont poate avea o singură sesiune activă. Oprește serverul cu `Ctrl+C`.

## Protocol și verificări

Fiecare mesaj este un obiect JSON UTF-8. Primii patru octeți codifică lungimea corpului în ordinea de rețea, iar corpul are cel mult 64 KiB. Serverul răspunde cu `pong` la `ping`. Clientul verifică lanțul de încredere folosind CA-ul indicat și validează identitatea serverului din SAN. Versiunea minimă este TLS 1.3 dacă Python o suportă, respectiv TLS 1.2 dacă biblioteca TLS din Python nu suportă TLS 1.3.

Cererile `register` și `login` conțin câmpurile `type`, `username` și `password`. Serverul răspunde printr-un obiect de tip `auth_result` cu rezultatul în `status`. Clientul trimite cererile după stabilirea și validarea conexiunii TLS.

Pentru o cerere `chat`, clientul trimite `recipient` și `text`. Serverul preia identitatea expeditorului din sesiunea autentificată și trimite către destinatar un mesaj `chat` cu `sender` și `text`. Expeditorul primește un rezultat `chat_result`. Starea `sent` arată că serverul a transmis mesajul pe conexiunea TLS a destinatarului. Serverul intermediază două conexiuni TLS și retransmite mesajele fără istoric în baza de date.

```powershell
python -m unittest discover -s tests -v
```

Cele 21 de teste au trecut în mediul local. Ele acoperă validarea TLS, protocolul de mesaje, înregistrarea, autentificarea și limitarea încercărilor. Testele de mesagerie verifică livrarea în ambele direcții, identitatea expeditorului, respingerea mesajelor neautentificate sau invalide și reconectarea. Testele TLS folosesc certificate și conturi sintetice și necesită OpenSSL și acces la `127.0.0.1`.

Interfața grafică și demonstrația Wireshark fac parte din etapele următoare.
