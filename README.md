# MediMind

A small Flask app where users register, log in and keep track of their own medicines,
reminder times and **encrypted** dosage notes that only they can see, while admins manage
the shared medicine list.

Features: reminders with a date and a time, "repeat every day", mark a dose as taken,
search, a medicine list to pick from (or type your own), change password, and a dark
and a light theme.

Secure Software Development + Secure DevOps mini project, UKH, CS-CS Sec 2.
Omar Mohammed Fawzi & Zheen Maghdid. **Invented data only. Test only on localhost.**

## Run it on your laptop (Windows PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env        # then open .env and fill in your own values
python app.py                 # open http://localhost:5000
```

Make the two keys for `.env`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"                                  # SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # DATA_KEY
```

Use **http://localhost:5000** in the browser. The session cookie is `Secure`, and browsers
only send Secure cookies over plain http to `localhost`.

## Test accounts (invented)

The database is created on the first start, with these accounts:

| Username | Role  | Password                         |
|----------|-------|----------------------------------|
| admin    | admin | the `ADMIN_PASSWORD` in your `.env` |
| sara     | user  | the `DEMO_PASSWORD` in your `.env`  |
| ali      | user  | the `DEMO_PASSWORD` in your `.env`  |
| omar     | user  | the `OMAR_PASSWORD` in your `.env`  |

To start again with fresh demo data: stop the app, delete `medimind.db`, start it again.
A database from an older version gets its new columns added when the app starts.

## Run the tests

```powershell
pytest -q        # 28 passed
```

## Routes

| Route | What it does | Who |
|---|---|---|
| `/` | Home page | everyone |
| `/register` | Create an account | everyone |
| `/login` | Log in (max 5 tries a minute) | everyone |
| `/logout` | Log out (POST) | logged in |
| `/dashboard` | My reminders only (search with `?q=`) | logged in |
| `/reminders/add` | Add a reminder | logged in |
| `/reminders/<id>/edit` | Edit my reminder | owner only |
| `/reminders/<id>/delete` | Delete my reminder (POST) | owner only |
| `/reminders/<id>/taken` | Mark my reminder taken, or undo (POST) | owner only |
| `/account/password` | Change my password (max 5 tries a minute) | logged in |
| `/admin/medicines` | List and add medicine suggestions | admin only |
| `/admin/medicines/<id>/delete` | Delete a medicine suggestion (POST) | admin only |

## Security controls

From our weeks: server-side allowlist validation (`re.fullmatch`), parameterized queries (`?`),
debug off with one error page and safe logging, secrets in `.env`, dosage notes encrypted with
Fernet, passwords hashed with salted scrypt, a secure session cookie and logout, and each user
sees only their own data.

New concepts (each has a switch in `.env`, `1` = ON, `0` = OFF, restart after changing):

| Switch | New concept | Attack demo |
|---|---|---|
| `CSRF_ON` | CSRF token on every form (Flask-WTF) | `attack/csrf_attack.html` |
| `RATE_LIMIT_ON` | 5 login tries a minute (Flask-Limiter) | `attack/brute_force.py` |
| `RBAC_ON` | admin vs user roles | log in as sara, open `/admin/medicines` |

### CSRF demo
1. Log in as sara at http://localhost:5000.
2. Second terminal: `cd attack` then `python -m http.server 8000`
3. Open http://localhost:8000/csrf_attack.html in the same browser.
   OFF: sara's 08:00 reminder disappears. ON: Error 400, nothing deleted.

### Brute-force demo
`python attack/brute_force.py`. OFF: it finds sara's password. ON: 429 after 5 tries.

## Docker

```powershell
docker build -t myapp:v1 .
docker run -p 5000:5000 --env-file .env myapp:v1      # open http://localhost:5000
docker run --rm myapp:v1 ls -a                         # no .env inside the image
```

## Kubernetes (Docker Desktop)

```powershell
kubectl create secret generic medimind-secrets --from-env-file=.env
kubectl apply -f deployment.yaml
kubectl apply -f service.yaml
kubectl get pods                                       # 2 Pods, Running
kubectl port-forward service/medimind 8080:5000        # open http://localhost:8080
```

In a second terminal, delete the Pods and watch new ones start:

```powershell
kubectl delete pod -l app=medimind
kubectl get pods                                       # new names, Running again
```

Deleting the Pods also stops the port-forward (it was connected to one of them).
Press Ctrl+C in the first terminal and run the port-forward line again.
Each Pod has its own SQLite file, so new Pods start with fresh demo data.
