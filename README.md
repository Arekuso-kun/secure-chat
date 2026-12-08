# SecureChat Web

SecureChat Web este un proiect academic SASI despre mesagerie web securizată. Interfața React și API-ul FastAPI rulează pe aceeași origine HTTPS. Doi utilizatori autentificați pot conversa în timp real prin WSS, cu minimum TLS 1.3. Specificația proiectului se află în copia locală `docs/PROJECT_SPEC.md`.

```mermaid
flowchart LR
    A["Browser A · React"] <-->|HTTPS / WSS| API["FastAPI · Uvicorn"]
    B["Browser B · React"] <-->|HTTPS / WSS| API
    API -->|SQLAlchemy| DB[("SQLite · conturi și sesiuni")]
```

## Instalare și pornire pe Windows

Comenzile se rulează în PowerShell, din rădăcina proiectului. Am verificat Python 3.14.5, OpenSSL 3.6.2, FastAPI 0.165.2, Uvicorn 0.56.0, websockets 17.4, SQLAlchemy 2.1.10 și argon2-cffi 25.1.0. Python folosește biblioteca OpenSSL 3.0.20 pentru TLS, iar scriptul de certificate folosește executabilul `openssl` din `PATH`.

Pentru interfață, am folosit Node.js 24.15.0, npm 12.2.3, React 19.3.1, TypeScript 7.0.2, Vite 8.4.1 și Tailwind CSS 4.3.5. `npm ci` instalează versiunile din lockfile. Componentele shadcn/ui sunt generate din registrul oficial. [Instalarea shadcn/ui cu Vite](https://ui.shadcn.com/docs/installation/vite)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
```

Generează certificatele de laborator dacă directorul `certs/` lipsește. Scriptul creează o CA locală și un certificat de server cu numele `localhost` și adresa `127.0.0.1` în SAN. Dacă ai deja certificate valide, poți trece direct la pornire.

```powershell
.\.venv\Scripts\python.exe scripts/generate_lab_certs.py
.\.venv\Scripts\python.exe -m backend.serve
```

Serverul ascultă exclusiv pe `127.0.0.1`, implicit pe portul `8443`. Pentru alt port sau alte fișiere de certificat, folosește opțiunile `--port`, `--cert` și `--key`. Oprește serverul cu `Ctrl+C`.

Deschide `https://localhost:8443` după ce browserul are încredere în CA locală. FastAPI servește paginile React și resursele compilate, iar cererile HTTP și WSS folosesc aceeași origine. Pentru dezvoltare, `npm --prefix frontend run watch` recompune resursele. Reîncarcă pagina ca să vezi modificările.

Uvicorn încarcă `server.pem` și `server.key`, iar contextul TLS este configurat la pornire cu `minimum_version = TLSv1_3`. Certificatul public `ca.pem` este folosit de client pentru validare. Cheia `ca.key` rămâne la emitent. [Configurarea contextului TLS în Uvicorn](https://uvicorn.dev/deployment/#customizing-the-ssl-context)

## Verificarea conexiunii

Cu serverul pornit, rulează în alt terminal. Răspunsul așteptat este `{"status":"ok"}`.

```powershell
.\.venv\Scripts\python.exe -c "from http.client import HTTPSConnection; import ssl; c = HTTPSConnection('localhost', 8443, context=ssl.create_default_context(cafile='certs/ca.pem'), timeout=5); c.request('GET', '/api/health'); print(c.getresponse().read().decode('utf-8'))"
```

Pentru a vedea versiunea TLS și suita negociate, trimite o cerere HTTP completă prin OpenSSL, cu verificarea lanțului și a numelui activă. Rezultatul așteptat include `Verification: OK`, `TLSv1.3` și `HTTP/1.1 200 OK`.

```powershell
$secureChatRequest = "GET /api/health HTTP/1.1`r`nHost: localhost:8443`r`nConnection: close`r`n`r`n"
$secureChatRequest | openssl s_client -connect 127.0.0.1:8443 -servername localhost -verify_hostname localhost -CAfile certs/ca.pem -verify_return_error -brief -ign_eof
```

## Încrederea în CA pentru browser

Pentru verificarea manuală într-un browser care folosește depozitul de certificate Windows, importă în depozitul utilizatorului curent certificatul public al CA generate local. Apoi deschide `https://localhost:8443`.

```powershell
certutil.exe -user -addstore Root certs\ca.pem
```

După demonstrație, elimină exact certificatul importat, identificat prin amprenta fișierului `ca.pem`. [Comenzile Windows pentru depozitul de certificate](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)

```powershell
$secureChatThumbprint = (Get-PfxCertificate -FilePath 'certs/ca.pem').Thumbprint
certutil.exe -user -delstore Root $secureChatThumbprint
```

## Demonstrație în două sesiuni de browser

1. Deschide `https://localhost:8443` în două profiluri de browser separate sau într-o fereastră normală și una privată. Ambele trebuie să aibă încredere în CA de laborator.
2. Înregistrează și autentifică în fiecare fereastră câte un cont fictiv, de exemplu `alice` și `bob`. Verifică indicatorul „WSS conectat” și selectează celălalt utilizator din listă.
3. Trimite câte un mesaj din ambele ferestre. Mesajul trimis apare la expeditor după confirmarea serverului. Conversația rămâne în memoria filei și se golește la reîncărcare.
4. Folosește „Ieși din cont” în una dintre ferestre. Celălalt utilizator vede destinatarul indisponibil când se actualizează lista online.

Aplicația afișează starea HTTPS și WSS. Pentru versiunea și suita TLS negociate, folosește comanda OpenSSL de mai sus sau detaliile conexiunii din browser. Serverul intermediar procesează textul mesajului pentru a-l livra destinatarului.

## Autentificare prin HTTPS

Repornește serverul după instalarea dependențelor actualizate. API-ul de autentificare folosește originea `https://localhost:8443`. Dacă pornești serverul cu alt port, folosește același port în URL și în antetul `Origin`.

| Metodă și rută | Rezultat |
| --- | --- |
| `POST /api/auth/register` | Creează contul și returnează `201` cu `username`. Un nume deja folosit returnează `409`. |
| `POST /api/auth/login` | Returnează `200` cu `username` și `csrf_token` și trimite cookie-ul de sesiune. Credențialele greșite returnează `401`. |
| `GET /api/auth/me` | Returnează `username` și `csrf_token` pentru sesiunea curentă. O sesiune absentă, expirată sau revocată returnează `401`. |
| `POST /api/auth/logout` | Verifică sesiunea și `X-CSRF-Token`, revocă sesiunea și expiră cookie-ul. La succes returnează `204`. |

Înregistrarea și autentificarea primesc JSON cu `username` și `password`. Numele are 3–32 de litere ASCII, cifre sau caractere `_`, iar majusculele sunt normalizate. Parola are 12–128 de caractere. Toate cererile `POST` din tabel trebuie să trimită antetul `Origin` identic cu originea HTTPS locală. Pentru logout, clientul trimite `csrf_token` în antetul `X-CSRF-Token`. [Protecția CSRF, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

SQLite păstrează conturile cu hash-uri Argon2id și salturi distincte. Cookie-ul `__Host-securechat_session` este `HttpOnly`, `Secure`, `SameSite=Strict`, are `Path=/` și expiră implicit după 8 ore. Baza reține amprenta SHA-256 a identificatorului aleatoriu. Autentificarea emite un identificator nou și revocă sesiunea indicată de cookie-ul anterior, dacă există. Răspunsurile de autentificare au `Cache-Control: no-store`. [Gestionarea sesiunilor, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

Baza implicită este `securechat-web.sqlite3`. Poți configura alt fișier cu `--db` și durata sesiunii cu `--session-seconds`. Limitele implicite pe 60 de secunde sunt 5 înregistrări pe IP, 15 autentificări pe IP și 5 autentificări pe nume de cont. La depășirea limitei, API-ul returnează `429` cu `Retry-After`. Serverul numără încercările în memorie, iar limitele se pot configura prin `--rate-window`, `--register-ip-limit`, `--login-ip-limit` și `--login-account-limit`.

## Mesagerie prin WSS

După autentificare, `GET /api/users` returnează `{"users":["bob"]}` atunci când Bob are o conexiune WSS activă. Lista conține doar nume de utilizator și exclude contul solicitantului. Fără o sesiune validă, ruta returnează `401`.

Conexiunea la `wss://localhost:8443/ws/chat` folosește cookie-ul de sesiune și antetul `Origin: https://localhost:8443`. Serverul respinge handshake-ul cu `403` când originea lipsește, diferă sau sesiunea este invalidă. Verifică sesiunea expeditorului și a destinatarului înainte de livrare. Expirarea sesiunii, logout-ul și emiterea unei sesiuni în locul celei anterioare închid conexiunile asociate cu codul `1008`. [Securitatea conexiunilor WebSocket, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)

Clientul trimite un mesaj JSON text de forma următoare.

```json
{"type":"message","recipient":"bob","text":"Salut!"}
```

Destinatarul primește un eveniment `message` cu `id`, `sender`, `recipient`, `text` și `sent_at`. Serverul stabilește expeditorul, generează ID-ul și marchează ora în UTC. Expeditorul primește `ack` cu aceleași câmpuri după predarea mesajului către cel puțin o conexiune WSS a destinatarului. Erorile `invalid_message` și `recipient_unavailable` sunt trimise ca evenimente `error`, cu `code` și `message`.

Textul are cel mult 2.000 de caractere, iar un mesaj WebSocket are cel mult 16 KiB. Serverul închide conexiunea pentru date binare (`1003`) sau mesaje supradimensionate (`1009`). Mesajele sunt retransmise în timp real și păstrate doar cât este necesar pentru livrare. SQLite stochează conturi și sesiuni.

## Teste

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v backend/tests
```

Pentru a rula doar fluxul HTTPS de înregistrare, autentificare și logout, folosește comanda de mai jos. Testul pornește serverul pe un port local temporar și încarcă direct CA-ul de test în client.

```powershell
.\.venv\Scripts\python.exe -m pytest -v backend/tests/test_https.py -k real_https_registration_login_and_logout
```

Pentru a rula doar testele de mesagerie WSS, folosește comanda următoare.

```powershell
.\.venv\Scripts\python.exe -m pytest -v backend/tests/test_wss.py
```

Au trecut 30 de teste automate, dintre care 15 în proces, 8 prin HTTPS real și 7 prin WSS real. Verificările acoperă servirea paginilor React și a resurselor, negocierea TLS 1.3, mesajele în ambele direcții, lista online, izolarea conversației și închiderea conexiunilor la revocare sau expirare.

Build-ul a reușit după instalarea din lockfile. În Firefox 153 am verificat două profiluri independente, înregistrarea, autentificarea, livrarea în ambele direcții, afișarea markup-ului ca text, layoutul mobil și logout-ul. Profilul fără CA a respins certificatul, iar cele două profiluri cu CA de test au negociat TLS 1.3. Demonstrația Wireshark este etapa următoare.
