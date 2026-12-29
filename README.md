## Project Structure

```text
pawadopt_flask/
├── app.py                   # Core Flask app, auth, security, CRUD & export routes
├── models.py                # SQLAlchemy models (SQLite & MySQL compatible)
├── forms.py                 # Field, email-domain & magic-byte upload validators
├── seed.py                  # Idempotent demo data seeder
├── requirements.txt         # Pinned dependencies (PythonAnywhere-friendly)
├── .env.example             # Environment variable template
├── .gitignore               # Protects .env, instance/, static/uploads/ on deploy
├── wsgi_pythonanywhere.py   # WSGI template for PythonAnywhere
├── PYTHONANYWHERE_DEPLOY.md # Deployment, retention & optional OTP guide
├── instance/                # SQLite DB + private adoption_proofs/ (non-public)
├── static/
│   ├── style.css            # Unified light/dark design system
│   ├── script.js            # Tabs, navbar, email check, previews, adoption wizard
│   ├── images/              # Logo, banner, placeholder & sample pet photos
│   └── uploads/             # Public uploaded pet/avatar/community/cert files
└── templates/
    ├── base.html            # Fixed consistent navbar + flash toasts + modals
    ├── index.html           # Non-scrollable tabbed landing page + integrated auth
    ├── partials/            # Reusable pet_card.html
    ├── adopter/             # dashboard, browse, favorites, applications, pet_detail
    ├── shelter/             # dashboard, pets, pet_form, applications, appointments
    ├── admin/               # dashboard, users, verifications, pets, reports, audit_logs
    ├── shared/              # community, messages, notifications, profile, customize
    └── errors/              # 403, 404, 500
```
## Default Demo Accounts

| Role | Email | Password | Notes |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin@pawadopt.com` | `Admin@123` | Full analytics, verification & exports |
| **Shelter** | `vet@pawadopt.com` | `Vet@123` | Approved shelter workspace |
| **Adopter** | `adopter@pawadopt.com` | `Adopt@123` | Browse, save & apply for pets |
| **Pending Shelter** | `pendingvet@pawadopt.com` | `Vet@123` | Approve via Admin → Verify before signing in |

## Authentication Note (Comparison with `pawadopt-web.onrender.com`)

The original PHP build (`pawadopt-web.onrender.com` / `PawAdopt-main`) includes **Mailjet-powered 6-digit OTP** for email verification and password resets, alongside CSRF protection and login lockout.

`pawadopt_flask` natively includes:
- Session authentication with salted Werkzeug password hashing
- CSRF token enforcement on all state-changing forms & API calls
- Persistent login lockout after 5 failed attempts (`auth_login_attempts`)
- Email domain allowlist validation

Live Mailjet OTP email sending will be implemented when required (not enabled by default so no external API credentials are needed locally). See **Section 7** of [PYTHONANYWHERE_DEPLOY.md](PYTHONANYWHERE_DEPLOY.md) for the complete Mailjet OTP setup steps if it becomes a high-priority requirement.
