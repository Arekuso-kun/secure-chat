# SASI · Mesagerie securizată

Proiectul academic SASI folosește o aplicație de mesagerie web pentru a studia securitatea și performanța TLS. Interfața React și API-ul FastAPI rulează pe aceeași origine HTTPS. Doi utilizatori autentificați pot conversa în timp real prin WSS, cu minimum TLS 1.3. Specificația proiectului se află în copia locală `docs/PROJECT_SPEC.md`.

```mermaid
flowchart LR
    A["Browser A · React"] <-->|HTTPS / WSS| API["FastAPI · Uvicorn"]
    B["Browser B · React"] <-->|HTTPS / WSS| API
    API -->|SQLAlchemy| DB[("SQLite · conturi și sesiuni")]
```

## Instalare și pornire pe Windows

Comenzile se rulează în PowerShell, din rădăcina proiectului. Am verificat Python 3.14.5, OpenSSL 3.6.2, FastAPI 0.165.2, Uvicorn 0.56.0, websockets 17.4, SQLAlchemy 2.1.10 și argon2-cffi 25.1.0. Python folosește biblioteca OpenSSL 3.0.20 pentru TLS, iar scriptul de certificate folosește executabilul `openssl` din `PATH`.

Pentru interfață, am folosit Node.js 24.15.0, npm 12.2.3, React 19.3.1, TypeScript 7.0.2, Vite 8.4.1 și Tailwind CSS 4.3.5. `npm ci` instalează versiunile din lockfile. Componentele shadcn/ui provin din registrul oficial și includ variantele folosite în aplicație. [Instalarea shadcn/ui cu Vite](https://ui.shadcn.com/docs/installation/vite)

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
$sasiHealthRequest = "GET /api/health HTTP/1.1`r`nHost: localhost:8443`r`nConnection: close`r`n`r`n"
$sasiHealthRequest | openssl s_client -connect 127.0.0.1:8443 -servername localhost -verify_hostname localhost -CAfile certs/ca.pem -verify_return_error -brief -ign_eof
```

## Încrederea în CA pentru browser

Pentru verificarea manuală într-un browser care folosește depozitul de certificate Windows, importă în depozitul utilizatorului curent certificatul public al CA generate local. Apoi deschide `https://localhost:8443`.

```powershell
certutil.exe -user -addstore Root certs\ca.pem
```

După demonstrație, elimină exact certificatul importat, identificat prin amprenta fișierului `ca.pem`. [Comenzile Windows pentru depozitul de certificate](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)

```powershell
$sasiCaThumbprint = (Get-PfxCertificate -FilePath 'certs/ca.pem').Thumbprint
certutil.exe -user -delstore Root $sasiCaThumbprint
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
| `POST /api/auth/login` | Returnează `200` cu `username`, `csrf_token` și `research_access` și trimite cookie-ul de sesiune. Credențialele greșite returnează `401`. |
| `GET /api/auth/me` | Returnează `username`, `csrf_token` și `research_access` pentru sesiunea curentă. O sesiune absentă, expirată sau revocată returnează `401`. |
| `POST /api/auth/logout` | Verifică sesiunea și `X-CSRF-Token`, revocă sesiunea și expiră cookie-ul. La succes returnează `204`. |

Înregistrarea și autentificarea primesc JSON cu `username` și `password`. Numele are 3–32 de litere ASCII, cifre sau caractere `_`, iar majusculele sunt normalizate. Parola are 12–128 de caractere. Toate cererile `POST` din tabel trebuie să trimită antetul `Origin` identic cu originea HTTPS locală. Pentru logout, clientul trimite `csrf_token` în antetul `X-CSRF-Token`. [Protecția CSRF, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

SQLite păstrează conturile cu hash-uri Argon2id și salturi distincte. Cookie-ul `__Host-sasi_session` este `HttpOnly`, `Secure`, `SameSite=Strict`, are `Path=/` și expiră implicit după 8 ore. Baza reține amprenta SHA-256 a identificatorului aleatoriu. Autentificarea emite un identificator nou și revocă sesiunea indicată de cookie-ul anterior, dacă există. Răspunsurile de autentificare au `Cache-Control: no-store`. [Gestionarea sesiunilor, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

Baza implicită este `sasi.sqlite3`. Poți configura alt fișier cu `--db` și durata sesiunii cu `--session-seconds`. Limitele implicite pe 60 de secunde sunt 5 înregistrări pe IP, 15 autentificări pe IP și 5 autentificări pe nume de cont. La depășirea limitei, API-ul returnează `429` cu `Retry-After`. Serverul numără încercările în memorie, iar limitele se pot configura prin `--rate-window`, `--register-ip-limit`, `--login-ip-limit` și `--login-account-limit`.

## Mesagerie prin WSS

După autentificare, `GET /api/users` returnează `{"users":["bob"]}` atunci când Bob are o conexiune WSS activă. Lista conține doar nume de utilizator și exclude contul solicitantului. Fără o sesiune validă, ruta returnează `401`.

Conexiunea la `wss://localhost:8443/ws/chat` folosește cookie-ul de sesiune și antetul `Origin: https://localhost:8443`. Serverul respinge handshake-ul cu `403` când originea lipsește, diferă sau sesiunea este invalidă. Verifică sesiunea expeditorului și a destinatarului înainte de livrare. Expirarea sesiunii, logout-ul și emiterea unei sesiuni în locul celei anterioare închid conexiunile asociate cu codul `1008`. [Securitatea conexiunilor WebSocket, OWASP](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)

Clientul trimite un mesaj JSON text de forma următoare.

```json
{"type":"message","recipient":"bob","text":"Salut!"}
```

Destinatarul primește un eveniment `message` cu `id`, `sender`, `recipient`, `text` și `sent_at`. Serverul stabilește expeditorul, generează ID-ul și marchează ora în UTC. Expeditorul primește `ack` cu aceleași câmpuri după predarea mesajului către cel puțin o conexiune WSS a destinatarului. Erorile `invalid_message` și `recipient_unavailable` sunt trimise ca evenimente `error`, cu `code` și `message`.

Textul are cel mult 2.000 de caractere, iar un mesaj WebSocket are cel mult 16 KiB. Serverul închide conexiunea pentru date binare (`1003`) sau mesaje supradimensionate (`1009`). Mesajele sunt retransmise în timp real și păstrate doar cât este necesar pentru livrare. SQLite stochează conturi și sesiuni.

## Serviciul experimental WebSocket

Serviciul răspunde pe `/echo` exclusiv la adresa `127.0.0.1`. Cele trei scenarii folosesc același cod pentru retransmiterea mesajelor, cu limita de 16.384 de octeți și compresia WebSocket dezactivată. Serviciul rulează separat de chat și respinge cererile cu `Cookie` sau `Authorization`.

| Scenariu | Transport | Port implicit |
| --- | --- | --- |
| `ws` | WS | `8765` |
| `tls12` | WSS cu TLS 1.2 | `8766` |
| `tls13` | WSS cu TLS 1.3 | `8767` |

Pornește un scenariu într-un terminal PowerShell și rulează proba corespunzătoare în al doilea terminal.

```powershell
# Terminalul 1
.\.venv\Scripts\python.exe -m research.echo serve tls13

# Terminalul 2
.\.venv\Scripts\python.exe -m research.echo probe tls13
```

Repetă cu `ws` și `tls12` în ambele comenzi. Oprește fiecare server cu `Ctrl+C` înainte de a trece la următorul scenariu. Pentru alt port, transmite același `--port` ambelor comenzi.

Proba trimite mesajul sintetic `SASI_TEST_ECHO_01` și verifică egalitatea răspunsului. Pentru WSS, clientul verifică lanțul certificatului cu `certs/ca.pem`, verifică adresa `127.0.0.1` din SAN și raportează versiunea și suita TLS negociate. Pentru certificate din alt director, folosește `--cert` și `--key` la server și `--ca` la probă.

### Pilotul pentru latența mesajelor

Rulează comanda de mai jos cu porturile `8765`–`8767` libere. Serviciul echo rulează în procesul de măsurare, separat de chat, și se închide după fiecare sesiune. Runnerul deschide o conexiune nouă pentru sesiunea următoare.

```powershell
.\.venv\Scripts\python.exe -m research.rtt --profile pilot --seed 42
```

Pilotul are 3 blocuri. Fiecare bloc conține cele 15 combinații dintre transport și dimensiunea mesajului, în ordine randomizată cu seed-ul înregistrat. Fiecare sesiune deschide o conexiune, trimite 10 mesaje de încălzire și apoi măsoară 20 de probe. Totalul planificat este de 45 de sesiuni, 450 de probe de încălzire și 900 de probe RTT. RTT-ul include trimiterea, procesarea echo și recepția mesajului prin conexiunea deja stabilită. În exportul RTT, câmpurile pentru conectarea TCP și handshake-ul TLS rămân goale.

Fișierele `manifest.json`, `samples.csv` și `samples.json` sunt salvate în `research/results/raw/pilot/<run_id>/`. Manifestul conține configurația, ordinea sesiunilor, mediul și amprentele certificatelor. Coloana `warmup` identifică mesajele de încălzire. Exporturile includ sesiunile înregistrate înaintea unei întreruperi și erorile pe etape. Fiecare rulare creează un director nou. Profilul `--profile main` folosește 10 blocuri și 100 de probe măsurate per sesiune. Scrie în `research/results/raw/main/` și planifică 150 de sesiuni, 15.000 de probe RTT și 1.500 de mesaje de încălzire. Cele cinci dimensiuni sunt 64, 256, 1.024, 4.096 și 16.384 de octeți.

### Comparația handshake-ului TLS 1.2 și TLS 1.3

Rulează comanda de mai jos cu porturile `8766` și `8767` libere.

```powershell
.\.venv\Scripts\python.exe -m research.handshake --profile pilot --seed 42
```

Pilotul are 3 blocuri, fiecare cu o conexiune TLS 1.2 și una TLS 1.3, în ordine randomizată cu seed-ul înregistrat. Runnerul pornește serviciul echo aferent și creează un context client nou pentru fiecare conexiune. Verifică lanțul certificatului, adresa din SAN, versiunea TLS negociată și faptul că sesiunea TLS nu a fost reluată.

Coloana `tcp_connect_ms` măsoară apelul de conectare TCP. Coloana `handshake_ms` măsoară apelul `do_handshake()` pe socketul deja conectat. Clientul se conectează direct la `127.0.0.1`, închide conexiunea după handshake și înregistrează suita și eventualele erori. Crearea contextului TLS și închiderea conexiunii sunt în afara intervalelor măsurate.

Manifestul și exporturile CSV/JSON sunt în directorul unic afișat la pornire. Profilul `--profile main` planifică 30 de conexiuni pentru fiecare versiune TLS și scrie în `research/results/raw/main/`.

### Analiza latenței și a timpului de handshake

Instalează dependențele de analiză și transmite directorul unei rulări încheiate. Înlocuiește calea din ultima comandă cu cea afișată de runner.

```powershell
.\.venv\Scripts\python.exe -m pip install -r research/requirements.txt
$sasiRun = 'research/results/raw/pilot/<run_id>'
.\.venv\Scripts\python.exe -m research.analysis $sasiRun
```

Tabelele CSV/JSON apar în `research/results/processed/<profil>/<run_id>/`, iar graficele PNG în `research/results/figures/<profil>/<run_id>/`. Tabelele includ timpul mediu, timpul median, minimul, maximul și deviația standard. Analiza folosește Pandas pentru gruparea probelor și împerecherea sesiunilor pe blocuri, NumPy pentru operații numerice și Matplotlib pentru grafice. Versiunile sunt în `research/requirements.txt` și în metadatele analizei. Deviația standard este calculată pentru eșantion și rămâne necompletată când există mai puțin de două valori.

Graficele folosesc aceleași titluri în modurile Rapid și Complet. Modul apare în antetul rulării, iar numărul de observații sub grafic.

Pentru latența mesajelor, statisticile descriptive folosesc probele valide după încălzire. Comparațiile folosesc timpii mediani ai sesiunilor complete din același bloc și de aceeași dimensiune, cu WS ca referință. Pentru handshake, diferențele sunt calculate ca TLS 1.3 minus TLS 1.2 în același bloc, iar timpul TCP are statistici separate. Diferențele procentuale sunt raportate față de valoarea de referință din bloc. Rezultatele descriu măsurătorile locale și nu includ teste de semnificație.

Pentru studiul principal, rulează comenzile pe rând, cu porturile laboratorului libere și cu o sarcină de fundal cât mai stabilă. Analizează apoi cele două directoare rezultate separat.

```powershell
.\.venv\Scripts\python.exe -m research.rtt --profile main --seed 42
.\.venv\Scripts\python.exe -m research.handshake --profile main --seed 42
```

### Confidențialitatea traficului WebSocket

Cu porturile `8765`–`8767` libere, rulează comanda de mai jos. Pe Windows ai nevoie de Wireshark cu Dumpcap, TShark și adaptorul de captură loopback Npcap. Dacă executabilele Wireshark se află în alt director, folosește `--wireshark-dir`.

```powershell
.\.venv\Scripts\python.exe -m research.capture
```

Runnerul pornește fiecare scenariu local, limitează captura la portul lui și trimite mesajul `SASI_TEST_ECHO_01`. Salvează fișierele `ws.pcapng`, `tls12.pcapng` și `tls13.pcapng`, numerele cadrelor observate și tabelul `samples.csv`/`samples.json`. Capturile folosesc date sintetice și sunt analizate fără chei de sesiune TLS.

În captura WS, filtrul `websocket.payload.text == "SASI_TEST_ECHO_01"` identifică mesajul decodat. Pentru capturile WSS, filtrele `tls.handshake.type == 1 || tls.handshake.type == 2` și `tls.record.content_type == 23 || tls.record.opaque_type == 23` identifică mesajele Hello și cadrele cu recorduri TLS de tip exterior 23. În TLS 1.3, tipul exterior poate include trafic de handshake criptat. Fișierele `.frames.txt` conțin filtrele și cadrele observate în fiecare captură.

### Verificări de securitate

```powershell
.\.venv\Scripts\python.exe -m research.certificates
```

Runnerul folosește executabilul OpenSSL, verificat cu versiunea 3.6.2, pentru a genera două CA de laborator și patru certificate distincte. Clientul se conectează pe loopback prin WSS, folosește CA locală și validează numele `localhost`. Cele patru cazuri sunt verificate prin TLS 1.2 și prin TLS 1.3, pe porturi locale temporare. Coloana `target_tls_version` arată versiunea pentru care a fost încercată conexiunea, inclusiv în cazurile în care certificatul a fost respins.

Tabelul din directorul rulării consemnează rezultatul așteptat, rezultatul observat și eroarea reală de verificare pentru certificatul expirat, CA necunoscută și numele DNS nepotrivit. Directorul `public/` păstrează certificatele publice pentru reproducere. Cheile private generate sunt în directorul temporar folosit în timpul rulării. Suita de teste a aplicației acoperă separat autentificarea, revocarea, CSRF, originea WebSocket, limitarea încercărilor și autorizarea mesajelor.

## Experimente

Înregistrează contul de laborator în aplicație, apoi repornește serverul cu acel cont autorizat. Înlocuiește `laborator` cu numele contului tău. Folosește aceeași bază de date și același port ca la înregistrare.

```powershell
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m backend.serve --lab-user laborator
```

Autentifică-te cu acel cont și deschide **Experimente** din chat. Legătura deschide o filă separată pentru a păstra conversația în fila de chat. Poți deschide și `https://localhost:8443/research` direct. La pornire, serverul verifică dacă utilizatorul configurat există. Când pornești fără `--lab-user`, accesul la rezultate este dezactivat.

Pagina afișează starea și rezultatele rulării curente pentru latența mesajelor sau comparația handshake-ului, cu tabel, grafice PNG și export CSV/JSON. La pornirea serverului, pagina recuperează ultima rulare finalizată și analizată care corespunde protocolului curent. Datele tuturor rulărilor rămân pe disc, în directoarele lor. Pentru capturile de trafic și verificările de securitate, folosește comenzile de laborator de mai sus.

Pentru butonul **Pornește experimentul**, instalează dependențele de analiză în același mediu virtual cu serverul HTTPS și lasă libere porturile `8765`–`8767`.

```powershell
.\.venv\Scripts\python.exe -m pip install -r research/requirements.txt
```

Alege **Latența mesajelor** sau **Comparația handshake-ului TLS 1.2 și TLS 1.3**. În câmpul **Mod**, selectează **Rapid** sau **Complet**, apoi apasă **Pornește experimentul**. La măsurarea latenței, modul rapid include 900 de probe în 45 de sesiuni, iar modul complet include 15.000 de probe în 150 de sesiuni. La comparația handshake-ului, cele două moduri folosesc 6, respectiv 60 de conexiuni, în număr egal pentru fiecare versiune TLS. Ambele folosesc seed `42` și certificatele din `certs/`.

Serverul permite o singură rulare activă pentru ambele experimente. Limitele de măsurare pentru latență sunt de 100 s la pilot și 195 s la principal. Pentru handshake, limitele sunt de 70 s și 170 s. Analiza are o limită de 45 s. La final, pagina afișează automat tabelul și graficele. Dacă o etapă eșuează, starea din pagină indică etapa respectivă.

## Rulări de referință

Artefactele sunt locale. Fiecare identificator corespunde directorului propriu din `research/results/raw/main/`. Pentru latență și handshake, același identificator leagă manifestul și probele brute de tabelele din `processed/main/` și graficele din `figures/main/`.

| Verificare | Rulare | Rezultat observat |
| --- | --- | --- |
| Confidențialitatea traficului WebSocket | `20261208T210454Z-7623278ec44b` | Mesajul sintetic a fost decodat în captura WS. TShark a identificat cadre TLS în ambele capturi WSS fără să afișeze mesajul. |
| Latența mesajelor, profil principal | `20261208T230205Z-6cd6aa87f0de` | 150 de sesiuni, 15.000 de probe valide, 1.500 de mesaje de încălzire, zero erori. |
| Comparația handshake-ului TLS 1.2 și TLS 1.3, profil principal | `20261208T230202Z-f6f6a0f51563` | 60 de handshake-uri valide, câte 30 per versiune TLS, zero erori. |
| Verificări de securitate | `20261208T225409Z-b889d407ec48` | 8 rezultate conforme. Pentru fiecare versiune TLS, certificatul valid a fost acceptat, iar cele trei cazuri nevalide au fost respinse. |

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

Cele 30 de teste ale aplicației acoperă servirea paginilor React și a resurselor, negocierea TLS 1.3, mesajele în ambele direcții, lista online, izolarea conversației și închiderea conexiunilor la revocare sau expirare. Testele serviciului experimental și ale runnerelor se pot rula separat.

```powershell
.\.venv\Scripts\python.exe -m pytest -v backend/tests/test_research_echo.py backend/tests/test_research_rtt.py backend/tests/test_research_handshake.py backend/tests/test_research_certificates.py backend/tests/test_research_api.py
```

Build-ul a reușit după instalarea din lockfile. În Firefox 153 am verificat două profiluri independente, înregistrarea, autentificarea, livrarea în ambele direcții, afișarea markup-ului ca text, layoutul mobil și logout-ul. Profilul fără CA a respins certificatul, iar cele două profiluri cu CA de test au negociat TLS 1.3.
