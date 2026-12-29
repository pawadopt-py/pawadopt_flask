"""PawAdopt Flask — Main Application.

Structured after the clean single-app Flask layout of p0stmortem_flask
(app.py + templates/ + static/), expanded with full SQLAlchemy CRUD,
role-based access control (ADOPTER, SHELTER/VETERINARY, ADMIN), CSRF
protection, private adoption document storage, and PythonAnywhere readiness.
"""

# ─────────────────────────────────────────────────────────────────────────────
# Dependencies
# ─────────────────────────────────────────────────────────────────────────────
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
from datetime import datetime, timedelta
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from sqlalchemy import func, or_, text
from sqlalchemy.exc import IntegrityError

from forms import (
    ALLOWED_DOC_EXTS,
    ALLOWED_IMAGE_EXTS,
    ALLOWED_PDF_EXTS,
    CIVIL_STATUS_OPTIONS,
    EMAIL_RE,
    HOME_TYPE_OPTIONS,
    INCOME_OPTIONS,
    MAX_UPLOAD_BYTES,
    ORG_TYPE_OPTIONS,
    RESIDENCE_OPTIONS,
    SEX_OPTIONS,
    SHELTER_VERIFICATION_CHECKLIST,
    SICK_POLICY_OPTIONS,
    USERNAME_RE,
    clean_text,
    get_allowed_email_domains,
    normalize_phone,
    save_validated_file,
    validate_adoption_application,
    validate_email_domain,
    validate_pet_form,
    validate_shelter_verification,
    validate_uploaded_file,
)
from models import (
    ACTIVE_APPLICATION_STATUSES,
    AccountDeletionRequest,
    AdopterProfile,
    AdminReport,
    AdoptionApplication,
    Appointment,
    AuditLog,
    CommunityComment,
    CommunityPost,
    CommunityReport,
    Conversation,
    Favorite,
    LoginAttempt,
    Message,
    Notification,
    Pet,
    PetPhoto,
    ShelterProfile,
    ShelterVerification,
    SiteContent,
    User,
    UserFeedback,
    UserPreference,
    db,
    utcnow,
)

# ─────────────────────────────────────────────────────────────────────────────
# Core App & Configuration
# ─────────────────────────────────────────────────────────────────────────────
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')

INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
PRIVATE_PROOFS_DIR = os.path.join(INSTANCE_DIR, "adoption_proofs")
PRIVATE_SHELTER_DOCS_DIR = os.path.join(INSTANCE_DIR, "shelter_verifications")
PUBLIC_UPLOADS_DIR = os.path.join(BASE_DIR, "static", "uploads")
UPLOAD_SUBDIRS = ("pets", "avatars", "certificates", "community")

os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(PRIVATE_PROOFS_DIR, exist_ok=True)
os.makedirs(PRIVATE_SHELTER_DOCS_DIR, exist_ok=True)
for _sub in UPLOAD_SUBDIRS:
    os.makedirs(os.path.join(PUBLIC_UPLOADS_DIR, _sub), exist_ok=True)

# Database URL: defaults to local SQLite; set DATABASE_URL for PythonAnywhere MySQL
_default_sqlite = f"sqlite:///{os.path.join(INSTANCE_DIR, 'pawadopt.db').replace(os.sep, '/')}"
_db_url = os.environ.get("DATABASE_URL", "").strip() or _default_sqlite
if _db_url.startswith("mysql://"):
    _db_url = _db_url.replace("mysql://", "mysql+pymysql://", 1)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or "dev-pawadopt-change-me-in-production"
app.config["SQLALCHEMY_DATABASE_URI"] = _db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
# PythonAnywhere MySQL closes idle connections after 300s; recycle at 280s.
if _db_url.startswith("mysql"):
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
        "pool_recycle": 280,
        "pool_pre_ping": True,
    }
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB total request cap
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

db.init_app(app)

def _ensure_shelter_verification_columns() -> None:
    """Non-destructive migration for existing SQLite/MySQL databases."""
    from sqlalchemy import inspect as sa_inspect
    inspector = sa_inspect(db.engine)
    if "shelter_verifications" not in inspector.get_table_names():
        return
    existing = {c["name"] for c in inspector.get_columns("shelter_verifications")}
    additions = [
        ("application_data", "TEXT"),
        ("admin_checklist", "TEXT"),
        ("reviewed_by", "INTEGER"),
        ("reviewed_at", "DATETIME"),
    ]
    for col_name, col_type in additions:
        if col_name not in existing:
            db.session.execute(
                text(f"ALTER TABLE shelter_verifications ADD COLUMN {col_name} {col_type}")
            )
    db.session.commit()


with app.app_context():
    db.create_all()
    _ensure_shelter_verification_columns()

# Document labels for private adoption & shelter verification attachments
ADOPTION_DOC_LABELS = {
    "valid_id_image": "Valid Government ID",
    "income_proof": "Proof of Income",
    "home_photo": "Home / Living Space Photo",
    "landlord_permission_image": "Landlord / HOA Pet Permission",
    "current_pets_photo": "Current Pets / Vaccination Card",
}
SHELTER_DOC_LABELS = {
    "rep_id_image": "Representative Valid ID",
    "facility_photo": "Shelter Premises Photo",
    "registration_doc": "Permit / Registration Document",
    "vet_endorsement_doc": "Partner Clinic Endorsement",
}


# ─────────────────────────────────────────────────────────────────────────────
# Security, Auth & Utility Helpers
# ─────────────────────────────────────────────────────────────────────────────

def get_csrf_token() -> str:
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


def verify_csrf_token() -> bool:
    expected = session.get("_csrf_token", "")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def csrf_protect():
    if not verify_csrf_token():
        if request.is_json or request.headers.get("X-Requested-With") == "fetch":
            return jsonify(success=False, message="Session expired or invalid CSRF token. Please refresh."), 403
        flash("Your session token expired. Please try again.", "error")
        return redirect(request.referrer or url_for("index"))
    return None


def get_current_user() -> User | None:
    if hasattr(g, "_current_user"):
        return g._current_user
    uid = session.get("user_id")
    user = db.session.get(User, uid) if uid else None
    if user and not user.is_active:
        session.clear()
        user = None
    g._current_user = user
    return user


def dashboard_url_for(user: User) -> str:
    if user.role == "ADOPTER":
        return url_for("adopter_dashboard")
    if user.is_shelter_role:
        return url_for("shelter_dashboard")
    return url_for("admin_dashboard")


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_current_user():
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("index", tab="auth", next=request.path) + "#auth")
        return fn(*args, **kwargs)
    return wrapper


def roles_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                flash("Please sign in to continue.", "warning")
                return redirect(url_for("index", tab="auth", next=request.path) + "#auth")
            if user.role not in allowed_roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def log_action(user: User | None, action: str, details: str) -> None:
    try:
        db.session.add(
            AuditLog(
                user_id=user.user_id if user else None,
                username=user.username if user else "guest",
                role=user.role if user else "GUEST",
                action=action[:100],
                details=details[:2000],
                ip_address=(request.remote_addr or "")[:45],
                user_agent=(request.user_agent.string or "")[:255],
            )
        )
        db.session.commit()
    except Exception:
        db.session.rollback()


def notify(user_id: int, notif_type: str, title: str, message: str = "", link: str = "") -> None:
    try:
        db.session.add(
            Notification(
                user_id=user_id,
                type=notif_type[:50],
                title=title[:200],
                message=message[:1000],
                link=link[:255],
            )
        )
        db.session.commit()
    except Exception:
        db.session.rollback()


def get_site_content(key: str, default: str = "") -> str:
    row = db.session.get(SiteContent, key)
    return row.content_value if row else default


def _lockout_keys(identifier: str) -> tuple[str, str]:
    id_hash = hashlib.sha256(identifier.strip().lower().encode("utf-8")).hexdigest()
    ip_hash = hashlib.sha256((request.remote_addr or "unknown").encode("utf-8")).hexdigest()
    return id_hash, ip_hash


def is_login_locked(identifier: str) -> tuple[bool, int]:
    id_hash, ip_hash = _lockout_keys(identifier)
    rec = db.session.get(LoginAttempt, (id_hash, ip_hash))
    if rec and rec.locked_until and rec.locked_until > utcnow():
        mins = max(1, int((rec.locked_until - utcnow()).total_seconds() // 60) + 1)
        return True, mins
    return False, 0


def record_failed_login(identifier: str) -> None:
    id_hash, ip_hash = _lockout_keys(identifier)
    now = utcnow()
    rec = db.session.get(LoginAttempt, (id_hash, ip_hash))
    if not rec:
        rec = LoginAttempt(
            identifier_hash=id_hash,
            ip_hash=ip_hash,
            failed_attempts=1,
            window_started_at=now,
        )
        db.session.add(rec)
    else:
        if now - rec.window_started_at > timedelta(minutes=15):
            rec.failed_attempts = 1
            rec.window_started_at = now
            rec.locked_until = None
        else:
            rec.failed_attempts += 1
        if rec.failed_attempts >= 5:
            rec.locked_until = now + timedelta(minutes=10)
    db.session.commit()


def clear_failed_logins(identifier: str) -> None:
    id_hash, ip_hash = _lockout_keys(identifier)
    rec = db.session.get(LoginAttempt, (id_hash, ip_hash))
    if rec:
        db.session.delete(rec)
        db.session.commit()


def parse_screening(raw_json: str | None) -> dict:
    if not raw_json:
        return {}
    try:
        data = json.loads(raw_json)
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


# ─────────────────────────────────────────────────────────────────────────────
# Template Context & Filters
# ─────────────────────────────────────────────────────────────────────────────

@app.template_filter("from_json")
def from_json_filter(value):
    return parse_screening(value)


@app.template_filter("status_class")
def status_class_filter(status: str) -> str:
    mapping = {
        "Available": "badge-success",
        "Approved": "badge-success",
        "APPROVED": "badge-success",
        "Validated": "badge-teal",
        "COMPLETED": "badge-success",
        "RESOLVED": "badge-success",
        "CONFIRMED": "badge-teal",
        "Pending": "badge-warning",
        "PENDING": "badge-warning",
        "Submitted": "badge-info",
        "Under Review": "badge-warning",
        "UNDER_REVIEW": "badge-warning",
        "INFO_REQUESTED": "badge-info",
        "SCHEDULED": "badge-info",
        "RESCHEDULED": "badge-warning",
        "OPEN": "badge-warning",
        "Adopted": "badge-primary",
        "Rejected": "badge-danger",
        "REJECTED": "badge-danger",
        "Cancelled": "badge-muted",
        "CANCELLED": "badge-muted",
        "Withdrawn": "badge-muted",
        "Removed": "badge-danger",
        "DISMISSED": "badge-muted",
    }
    return mapping.get(status, "badge-info")


@app.template_filter("fmt_dt")
def fmt_dt_filter(value, fmt="%b %d, %Y · %I:%M %p"):
    if not value:
        return "—"
    return value.strftime(fmt)


@app.context_processor
def inject_globals():
    user = get_current_user()
    unread_notifs = 0
    unread_msgs = 0
    pending_verifications = 0
    ui_pref = None

    if user:
        unread_notifs = Notification.query.filter_by(user_id=user.user_id, is_read=False).count()
        unread_msgs = Message.query.filter_by(receiver_id=user.user_id, is_read=False).count()
        ui_pref = user.preferences
        if user.role == "ADMIN":
            pending_verifications = User.query.filter(
                User.role.in_(["SHELTER", "VETERINARY"]),
                User.approval_status == "PENDING",
            ).count()

    return {
        "current_user": user,
        "csrf_token": get_csrf_token,
        "unread_notifs": unread_notifs,
        "unread_msgs": unread_msgs,
        "pending_verifications": pending_verifications,
        "ui_pref": ui_pref,
        "dashboard_url": dashboard_url_for(user) if user else url_for("index"),
        "doc_labels": ADOPTION_DOC_LABELS,
        "shelter_doc_labels": SHELTER_DOC_LABELS,
        "shelter_checklist": SHELTER_VERIFICATION_CHECKLIST,
        "allowed_email_domains": sorted(get_allowed_email_domains()),
        "site": {
            "banner_title": get_site_content("homepage_banner_title", "Find a friend, give a home."),
            "banner_subtitle": get_site_content(
                "homepage_banner_subtitle",
                "PawAdopt connects loving adopters with trusted local shelters.",
            ),
            "about_text": get_site_content("about_text", ""),
            "support_email": get_site_content("support_email", "pawsadopt.pup@gmail.com"),
            "support_facebook": get_site_content("support_facebook", "https://facebook.com/pawadopt.pup"),
            "vet_portal_url": get_site_content(
                "vet_portal_url", "https://www.facebook.com/paranaqueveterinaryservicesoffice"
            ),
        },
        "now_year": datetime.now().year,
    }


@app.errorhandler(413)
def handle_file_too_large(_err):
    flash("Uploaded files are too large. Keep each file under 5 MB.", "error")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(403)
def handle_forbidden(_err):
    return render_template("errors/403.html"), 403


@app.errorhandler(404)
def handle_not_found(_err):
    return render_template("errors/404.html"), 404


@app.errorhandler(500)
def handle_server_error(_err):
    db.session.rollback()
    return render_template("errors/500.html"), 500


# ─────────────────────────────────────────────────────────────────────────────
# Public / Landing Page (Non-Scrollable Tabbed Stage + Integrated Auth)
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Single non-scrollable tabbed landing page with integrated Sign In / Register."""
    active_tab = request.args.get("tab", "home")
    if active_tab not in ("home", "pets", "about", "stories", "vet", "auth"):
        active_tab = "home"
    auth_mode = request.args.get("mode", "login")
    if auth_mode not in ("login", "register"):
        auth_mode = "login"

    featured_pets = (
        Pet.query.filter_by(status="Available")
        .order_by(Pet.created_at.desc())
        .limit(6)
        .all()
    )
    stories = (
        UserFeedback.query.filter(UserFeedback.is_public.is_(True), UserFeedback.rating >= 4)
        .order_by(UserFeedback.created_at.desc())
        .limit(6)
        .all()
    )
    stats = {
        "available_pets": Pet.query.filter_by(status="Available").count(),
        "adopted_pets": Pet.query.filter_by(status="Adopted").count(),
        "shelters": User.query.filter(
            User.role.in_(["SHELTER", "VETERINARY"]),
            User.approval_status == "APPROVED",
            User.is_active.is_(True),
        ).count(),
        "adopters": User.query.filter_by(role="ADOPTER", is_active=True).count(),
    }

    return render_template(
        "index.html",
        active_tab=active_tab,
        auth_mode=auth_mode,
        next_url=request.args.get("next", ""),
        featured_pets=featured_pets,
        stories=stories,
        stats=stats,
    )


@app.route("/login")
def login_redirect():
    """Backward-compatible shortcut that opens the integrated Auth tab."""
    if get_current_user():
        return redirect(dashboard_url_for(get_current_user()))
    mode = request.args.get("mode", "login")
    return redirect(url_for("index", tab="auth", mode=mode, next=request.args.get("next", "")) + "#auth")


@app.route("/register")
def register_redirect():
    if get_current_user():
        return redirect(dashboard_url_for(get_current_user()))
    return redirect(url_for("index", tab="auth", mode="register") + "#auth")


@app.route("/health")
def health_check():
    """Lightweight health probe for verifying app + database CRUD connectivity."""
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify(
            status="ok",
            database="connected",
            engine=db.engine.name,
            users=User.query.count(),
            pets=Pet.query.count(),
        )
    except Exception as exc:
        return jsonify(status="error", detail=str(exc)), 500


# ─────────────────────────────────────────────────────────────────────────────
# Authentication Routes (Integrated POST targets from Landing Auth Tab)
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/auth/login", methods=["POST"])
def auth_login():
    err = csrf_protect()
    if err:
        return err

    identifier = clean_text(request.form.get("identifier"), 120)
    password = request.form.get("password") or ""
    selected_role = clean_text(request.form.get("role"), 20).upper()
    remember = request.form.get("remember") == "1"
    next_url = request.form.get("next", "").strip()

    if not identifier or not password:
        flash("Enter both your email/username and password.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    locked, mins = is_login_locked(identifier)
    if locked:
        flash(f"Too many failed attempts. Please try again in about {mins} minute(s).", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    user = User.query.filter(
        or_(
            func.lower(User.email) == identifier.lower(),
            func.lower(User.username) == identifier.lower(),
        )
    ).first()

    if not user or not user.check_password(password):
        record_failed_login(identifier)
        flash("Invalid username/email or password.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    # Enforce selected role group if user switched the role pill
    if selected_role == "SHELTER" and not user.is_shelter_role:
        flash("That account is not registered as a Shelter account.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")
    if selected_role in ("ADOPTER", "ADMIN") and user.role != selected_role:
        flash(f"That account is registered as {user.role_label}, not {selected_role.title()}.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    if not user.is_active:
        flash("This account has been deactivated. Contact an administrator.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    if user.is_shelter_role and user.approval_status == "REJECTED":
        flash("Your Shelter registration was declined. Contact support.", "error")
        return redirect(url_for("index", tab="auth", mode="login") + "#auth")

    clear_failed_logins(identifier)
    session.clear()
    session["user_id"] = user.user_id
    session.permanent = remember
    get_csrf_token()
    log_action(user, "login", f"Signed in as {user.role}.")

    # Pending / info-requested shelters sign straight into their verification portal!
    if user.is_shelter_role and user.approval_status != "APPROVED":
        flash(
            f"Welcome, {user.display_name}! Please complete or check your Shelter Verification dossier to unlock full listings.",
            "info",
        )
        return redirect(url_for("shelter_verification"))

    flash(f"Welcome back, {user.display_name}!", "success")

    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    return redirect(dashboard_url_for(user))


@app.route("/auth/register", methods=["POST"])
def auth_register():
    err = csrf_protect()
    if err:
        return err

    role = clean_text(request.form.get("role"), 20).upper()
    if role not in ("ADOPTER", "VETERINARY"):
        role = "ADOPTER"

    username = clean_text(request.form.get("username"), 50)
    email = clean_text(request.form.get("email"), 100).lower()
    full_name = clean_text(request.form.get("full_name"), 120)
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""
    privacy = request.form.get("privacy_consent") == "1"

    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3–32 characters (letters, numbers, _, ., -).")
    email_ok, email_err = validate_email_domain(email)
    if not email_ok:
        errors.append(email_err)
    if len(full_name) < 2:
        errors.append("Enter your full name or shelter name.")
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if password != confirm:
        errors.append("Passwords do not match.")
    if not privacy:
        errors.append("You must agree to the Privacy Policy & Terms.")

    if User.query.filter(func.lower(User.username) == username.lower()).first():
        errors.append("That username is already taken.")
    if User.query.filter(func.lower(User.email) == email).first():
        errors.append("An account with that email already exists.")

    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for("index", tab="auth", mode="register") + "#auth")

    approval = "PENDING" if role == "VETERINARY" else "APPROVED"
    user = User(
        role=role,
        approval_status=approval,
        username=username,
        email=email,
        is_active=True,
        email_verified_at=utcnow(),
        privacy_accepted_at=utcnow(),
    )
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    if role == "ADOPTER":
        db.session.add(AdopterProfile(adopter_id=user.user_id, full_name=full_name))
    else:
        db.session.add(
            ShelterProfile(
                shelter_id=user.user_id,
                shelter_name=full_name,
                contact_email=email,
                is_verified=False,
            )
        )
        db.session.add(
            ShelterVerification(
                shelter_id=user.user_id,
                status="PENDING",
                remarks="Submitted via integrated registration form.",
            )
        )
        for admin in User.query.filter_by(role="ADMIN").all():
            notify(
                admin.user_id,
                "PENDING_VERIFICATION",
                "New Shelter Registration",
                f"{full_name} ({username}) is awaiting verification.",
                url_for("admin_verifications"),
            )

    db.session.add(UserPreference(user_id=user.user_id))
    db.session.commit()
    log_action(user, "register", f"Created {role} account ({approval}).")

    if role == "VETERINARY":
        session.clear()
        session["user_id"] = user.user_id
        get_csrf_token()
        flash(
            "Shelter account created! Complete the Shelter Verification dossier below so an administrator can verify your shelter.",
            "success",
        )
        return redirect(url_for("shelter_verification"))

    session.clear()
    session["user_id"] = user.user_id
    get_csrf_token()
    flash(f"Welcome to PawAdopt, {full_name}! Your adopter account is ready.", "success")
    return redirect(url_for("adopter_dashboard"))


@app.route("/auth/logout", methods=["GET", "POST"])
def auth_logout():
    user = get_current_user()
    if user:
        log_action(user, "logout", "Signed out.")
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("index"))


# ─────────────────────────────────────────────────────────────────────────────
# Adopter Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/adopter/dashboard")
@roles_required("ADOPTER")
def adopter_dashboard():
    user = get_current_user()
    my_apps = (
        AdoptionApplication.query.filter_by(adopter_id=user.user_id)
        .order_by(AdoptionApplication.submitted_at.desc())
        .limit(5)
        .all()
    )
    upcoming_appts = (
        Appointment.query.filter_by(adopter_id=user.user_id)
        .filter(Appointment.status.in_(["SCHEDULED", "CONFIRMED", "RESCHEDULED"]))
        .order_by(Appointment.appointment_date.asc(), Appointment.appointment_time.asc())
        .limit(5)
        .all()
    )
    fav_ids = {f.pet_id for f in Favorite.query.filter_by(adopter_id=user.user_id).all()}
    recent_pets = (
        Pet.query.filter_by(status="Available")
        .order_by(Pet.created_at.desc())
        .limit(4)
        .all()
    )
    stats = {
        "applications": AdoptionApplication.query.filter_by(adopter_id=user.user_id).count(),
        "favorites": len(fav_ids),
        "appointments": Appointment.query.filter_by(adopter_id=user.user_id)
        .filter(Appointment.status.in_(["SCHEDULED", "CONFIRMED", "RESCHEDULED"]))
        .count(),
        "available_pets": Pet.query.filter_by(status="Available").count(),
    }
    my_feedback = (
        UserFeedback.query.filter_by(user_id=user.user_id)
        .order_by(UserFeedback.created_at.desc())
        .all()
    )
    return render_template(
        "adopter/dashboard.html",
        stats=stats,
        my_apps=my_apps,
        upcoming_appts=upcoming_appts,
        recent_pets=recent_pets,
        fav_ids=fav_ids,
        my_feedback=my_feedback,
    )


@app.route("/adopter/browse")
@roles_required("ADOPTER")
def adopter_browse():
    user = get_current_user()
    q = clean_text(request.args.get("q"), 80)
    species = clean_text(request.args.get("species"), 20)
    size = clean_text(request.args.get("size"), 20)
    sex = clean_text(request.args.get("sex"), 20)
    sort = request.args.get("sort", "newest")

    query = Pet.query.filter(Pet.status.in_(["Available", "Pending"]))
    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(Pet.name.ilike(like), Pet.breed.ilike(like), Pet.temperament.ilike(like), Pet.color.ilike(like))
        )
    if species in ("Dog", "Cat", "Other"):
        query = query.filter_by(species=species)
    if size in ("Small", "Medium", "Large"):
        query = query.filter_by(size=size)
    if sex in ("Male", "Female"):
        query = query.filter_by(sex=sex)

    if sort == "youngest":
        query = query.order_by(Pet.age_months.asc())
    elif sort == "oldest":
        query = query.order_by(Pet.age_months.desc())
    elif sort == "name":
        query = query.order_by(Pet.name.asc())
    else:
        query = query.order_by(Pet.status.asc(), Pet.created_at.desc())

    pets = query.all()
    fav_ids = {f.pet_id for f in Favorite.query.filter_by(adopter_id=user.user_id).all()}
    return render_template(
        "adopter/browse.html",
        pets=pets,
        fav_ids=fav_ids,
        filters={"q": q, "species": species, "size": size, "sex": sex, "sort": sort},
    )


@app.route("/adopter/pets/<int:pet_id>")
@login_required
def pet_detail(pet_id: int):
    user = get_current_user()
    pet = Pet.query.get_or_404(pet_id)
    if pet.status == "Removed" and user.role != "ADMIN" and pet.shelter_id != user.user_id:
        abort(404)

    is_fav = False
    existing_app = None
    if user.role == "ADOPTER":
        is_fav = (
            Favorite.query.filter_by(adopter_id=user.user_id, pet_id=pet_id).first() is not None
        )
        existing_app = AdoptionApplication.query.filter(
            AdoptionApplication.pet_id == pet_id,
            AdoptionApplication.adopter_id == user.user_id,
            AdoptionApplication.status.in_(ACTIVE_APPLICATION_STATUSES),
        ).first()

    shelter_profile = ShelterProfile.query.filter_by(shelter_id=pet.shelter_id).first()
    return render_template(
        "adopter/pet_detail.html",
        pet=pet,
        shelter_profile=shelter_profile,
        is_fav=is_fav,
        existing_app=existing_app,
        income_options=INCOME_OPTIONS,
        residence_options=RESIDENCE_OPTIONS,
        civil_status_options=CIVIL_STATUS_OPTIONS,
        sex_options=SEX_OPTIONS,
        sick_policy_options=SICK_POLICY_OPTIONS,
        home_type_options=HOME_TYPE_OPTIONS,
        max_adult_dob=(datetime.now().date() - timedelta(days=365 * 18 + 5)).isoformat(),
    )


@app.route("/adopter/pets/<int:pet_id>/apply", methods=["POST"])
@roles_required("ADOPTER")
def submit_adoption_application(pet_id: int):
    err = csrf_protect()
    if err:
        return err

    user = get_current_user()
    pet = Pet.query.get_or_404(pet_id)

    if pet.status != "Available":
        return jsonify(success=False, message="This pet is no longer available for adoption."), 409

    existing = AdoptionApplication.query.filter(
        AdoptionApplication.pet_id == pet_id,
        AdoptionApplication.adopter_id == user.user_id,
        AdoptionApplication.status.in_(ACTIVE_APPLICATION_STATUSES),
    ).first()
    if existing:
        return jsonify(success=False, message="You already have an active application for this pet."), 409

    data, errors, validated_files = validate_adoption_application(request.form, request.files)
    if errors:
        return (
            jsonify(
                success=False,
                message="Please fix the highlighted validation errors before submitting.",
                errors=errors,
            ),
            422,
        )

    saved_paths: list[str] = []
    docs_meta: dict[str, dict] = {}
    try:
        for doc_key, (file_obj, ext) in validated_files.items():
            stored_name, orig_name = save_validated_file(
                file_obj, PRIVATE_PROOFS_DIR, ext, prefix=f"{doc_key}_"
            )
            saved_paths.append(os.path.join(PRIVATE_PROOFS_DIR, stored_name))
            docs_meta[doc_key] = {
                "filename": stored_name,
                "original_name": orig_name,
                "ext": ext,
                "label": ADOPTION_DOC_LABELS.get(doc_key, doc_key),
            }

        data["documents"] = docs_meta
        data["privacy_consent"] = True
        data["privacy_consent_at"] = utcnow().strftime("%Y-%m-%d %H:%M:%S")

        application = AdoptionApplication(
            pet_id=pet.pet_id,
            shelter_id=pet.shelter_id,
            adopter_id=user.user_id,
            status="Submitted",
            message_to_shelter=data.get("why_adopt", ""),
            screening_responses=json.dumps(data, ensure_ascii=False),
        )
        db.session.add(application)
        db.session.commit()
    except Exception:
        db.session.rollback()
        for path in saved_paths:
            if os.path.exists(path):
                os.remove(path)
        raise

    log_action(
        user,
        "submit_application",
        f"Submitted adoption application #{application.application_id} for {pet.name} (#{pet.pet_id}) with {len(docs_meta)} document(s).",
    )
    notify(
        pet.shelter_id,
        "NEW_APPLICATION",
        f"New application for {pet.name}",
        f"{user.display_name} submitted an adoption application with {len(docs_meta)} attached document(s).",
        url_for("shelter_applications", app=application.application_id),
    )

    return jsonify(
        success=True,
        message=f"Your adoption application for {pet.name} has been submitted!",
        application_id=application.application_id,
        redirect_url=url_for("adopter_applications"),
    )


@app.route("/adopter/favorites")
@roles_required("ADOPTER")
def adopter_favorites():
    user = get_current_user()
    favs = (
        Favorite.query.filter_by(adopter_id=user.user_id)
        .order_by(Favorite.created_at.desc())
        .all()
    )
    pets = [f.pet for f in favs if f.pet and f.pet.status != "Removed"]
    fav_ids = {p.pet_id for p in pets}
    return render_template("adopter/favorites.html", pets=pets, fav_ids=fav_ids)


@app.route("/api/favorites/toggle", methods=["POST"])
@roles_required("ADOPTER")
def toggle_favorite():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    pet_id = request.form.get("pet_id", type=int) or (request.get_json(silent=True) or {}).get("pet_id")
    if not pet_id or not db.session.get(Pet, int(pet_id)):
        return jsonify(success=False, message="Pet not found."), 404

    existing = Favorite.query.filter_by(adopter_id=user.user_id, pet_id=int(pet_id)).first()
    if existing:
        db.session.delete(existing)
        db.session.commit()
        return jsonify(success=True, favorited=False, message="Removed from favorites.")
    db.session.add(Favorite(adopter_id=user.user_id, pet_id=int(pet_id)))
    db.session.commit()
    return jsonify(success=True, favorited=True, message="Saved to favorites!")


@app.route("/adopter/applications")
@roles_required("ADOPTER")
def adopter_applications():
    user = get_current_user()
    apps = (
        AdoptionApplication.query.filter_by(adopter_id=user.user_id)
        .order_by(AdoptionApplication.submitted_at.desc())
        .all()
    )
    appts = (
        Appointment.query.filter_by(adopter_id=user.user_id)
        .order_by(Appointment.appointment_date.asc(), Appointment.appointment_time.asc())
        .all()
    )
    return render_template("adopter/applications.html", applications=apps, appointments=appts)


@app.route("/applications/<int:app_id>/cancel", methods=["POST"])
@login_required
def cancel_application(app_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    application = AdoptionApplication.query.get_or_404(app_id)
    if application.adopter_id != user.user_id and user.role != "ADMIN":
        abort(403)
    if not application.is_cancellable and user.role != "ADMIN":
        flash("This application can no longer be cancelled.", "warning")
        return redirect(request.referrer or url_for("adopter_applications"))

    application.status = "Cancelled"
    application.reviewed_at = utcnow()
    application.decision_note = (application.decision_note or "") + "\nCancelled by user."
    db.session.commit()
    log_action(user, "cancel_application", f"Cancelled application #{app_id}.")
    notify(
        application.shelter_id,
        "APPLICATION_CANCELLED",
        f"Application #{app_id} cancelled",
        f"{user.display_name} cancelled their application for {application.pet.name}.",
        url_for("shelter_applications"),
    )
    flash("Application cancelled.", "info")
    return redirect(request.referrer or url_for("adopter_applications"))


@app.route("/applications/<int:app_id>/delete", methods=["POST"])
@login_required
def delete_application(app_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    application = AdoptionApplication.query.get_or_404(app_id)
    if application.adopter_id != user.user_id and user.role != "ADMIN":
        abort(403)

    # Remove stored private files from disk
    screening = parse_screening(application.screening_responses)
    for meta in (screening.get("documents") or {}).values():
        fname = os.path.basename(str(meta.get("filename", "")))
        fpath = os.path.join(PRIVATE_PROOFS_DIR, fname)
        if fname and os.path.isfile(fpath):
            os.remove(fpath)

    db.session.delete(application)
    db.session.commit()
    log_action(user, "delete_application", f"Deleted application #{app_id}.")
    flash("Application record deleted.", "success")
    return redirect(request.referrer or dashboard_url_for(user))


@app.route("/applications/<int:app_id>/files/<doc_key>")
@login_required
def view_application_file(app_id: int, doc_key: str):
    """Authorized streaming of private adoption verification images & PDFs."""
    user = get_current_user()
    application = AdoptionApplication.query.get_or_404(app_id)
    is_owner = user.role == "ADOPTER" and application.adopter_id == user.user_id
    is_shelter = user.is_shelter_role and application.shelter_id == user.user_id
    if not (is_owner or is_shelter or user.role == "ADMIN"):
        abort(403)

    screening = parse_screening(application.screening_responses)
    meta = (screening.get("documents") or {}).get(doc_key)
    if not meta or not meta.get("filename"):
        abort(404)

    filename = os.path.basename(meta["filename"])
    as_attachment = request.args.get("download") == "1" or meta.get("ext") == "pdf"
    return send_from_directory(
        PRIVATE_PROOFS_DIR,
        filename,
        as_attachment=as_attachment,
        download_name=meta.get("original_name") or filename,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Shelter Routes (including multi-step Verification Dossier)
# ─────────────────────────────────────────────────────────────────────────────

def _require_verified_shelter(user: User):
    """Redirect unapproved shelters to complete verification before publishing pets."""
    if user.is_shelter_role and user.approval_status != "APPROVED":
        flash("Complete Shelter Verification and await admin approval to unlock this feature.", "warning")
        return redirect(url_for("shelter_verification"))
    return None


@app.route("/shelter/verification", methods=["GET", "POST"])
@roles_required("SHELTER", "VETERINARY")
def shelter_verification():
    user = get_current_user()
    ver = (
        ShelterVerification.query.filter_by(shelter_id=user.user_id)
        .order_by(ShelterVerification.updated_at.desc())
        .first()
    )
    if not ver:
        ver = ShelterVerification(shelter_id=user.user_id, status="PENDING")
        db.session.add(ver)
        db.session.commit()

    existing_data = parse_screening(ver.application_data)
    existing_docs = existing_data.get("documents") or {}
    checklist = parse_screening(ver.admin_checklist)

    if request.method == "POST":
        err = csrf_protect()
        if err:
            return err

        data, errors, validated_files = validate_shelter_verification(
            request.form, request.files, existing_docs=existing_docs
        )
        if errors:
            for msg in errors.values():
                flash(msg, "error")
            merged_form = {**existing_data, **request.form.to_dict()}
            return render_template(
                "shelter/verification.html",
                ver=ver,
                data=merged_form,
                docs=existing_docs,
                checklist=checklist,
                errors=errors,
                org_type_options=ORG_TYPE_OPTIONS,
            )

        # Save new private documents
        docs_meta = dict(existing_docs)
        saved_paths: list[str] = []
        try:
            for doc_key, (file_obj, ext) in validated_files.items():
                stored_name, orig_name = save_validated_file(
                    file_obj, PRIVATE_SHELTER_DOCS_DIR, ext, prefix=f"shelter_{user.user_id}_{doc_key}_"
                )
                saved_paths.append(os.path.join(PRIVATE_SHELTER_DOCS_DIR, stored_name))
                docs_meta[doc_key] = {
                    "filename": stored_name,
                    "original_name": orig_name,
                    "ext": ext,
                    "label": SHELTER_DOC_LABELS.get(doc_key, doc_key),
                }

            data["documents"] = docs_meta
            data["verification_consent"] = True
            data["submitted_at"] = utcnow().strftime("%Y-%m-%d %H:%M:%S")
            ver.application_data = json.dumps(data, ensure_ascii=False)
            if ver.status in ("INFO_REQUESTED", "REJECTED", "PENDING"):
                ver.status = "PENDING"
            if user.approval_status in ("INFO_REQUESTED", "REJECTED"):
                user.approval_status = "PENDING"

            # Sync core fields to shelter profile for consistency
            prof = user.shelter_profile
            if not prof:
                prof = ShelterProfile(shelter_id=user.user_id, shelter_name=data["shelter_name"])
                db.session.add(prof)
            prof.shelter_name = data["shelter_name"]
            prof.phone = data["phone"]
            prof.contact_email = data["contact_email"]
            prof.address = data["address"]
            prof.city = data["city"]
            prof.website = data["website"]
            prof.description = data["mission"]

            db.session.commit()
        except Exception:
            db.session.rollback()
            for p in saved_paths:
                if os.path.exists(p):
                    os.remove(p)
            raise

        log_action(
            user,
            "submit_shelter_verification",
            f"Submitted shelter verification dossier with {len(docs_meta)} document(s).",
        )
        for admin in User.query.filter_by(role="ADMIN").all():
            notify(
                admin.user_id,
                "SHELTER_VERIFICATION_SUBMITTED",
                f"Shelter verification ready: {data['shelter_name']}",
                f"{user.username} submitted {len(docs_meta)} verification document(s) for review.",
                url_for("admin_verifications"),
            )
        flash("Shelter verification dossier submitted! Our admin team will review it shortly.", "success")
        return redirect(url_for("shelter_verification"))

    return render_template(
        "shelter/verification.html",
        ver=ver,
        data=existing_data,
        docs=existing_docs,
        checklist=checklist,
        errors={},
        org_type_options=ORG_TYPE_OPTIONS,
    )


@app.route("/shelter/verification/files/<int:user_id>/<doc_key>")
@login_required
def view_shelter_verification_file(user_id: int, doc_key: str):
    """Authorized streaming of private shelter verification IDs, permits & premises photos."""
    user = get_current_user()
    if user.role != "ADMIN" and user.user_id != user_id:
        abort(403)
    ver = (
        ShelterVerification.query.filter_by(shelter_id=user_id)
        .order_by(ShelterVerification.updated_at.desc())
        .first_or_404()
    )
    docs = parse_screening(ver.application_data).get("documents") or {}
    meta = docs.get(doc_key)
    if not meta or not meta.get("filename"):
        abort(404)
    filename = os.path.basename(meta["filename"])
    as_attachment = request.args.get("download") == "1" or meta.get("ext") == "pdf"
    return send_from_directory(
        PRIVATE_SHELTER_DOCS_DIR,
        filename,
        as_attachment=as_attachment,
        download_name=meta.get("original_name") or filename,
    )


@app.route("/shelter/dashboard")
@roles_required("SHELTER", "VETERINARY")
def shelter_dashboard():
    user = get_current_user()
    ver = ShelterVerification.query.filter_by(shelter_id=user.user_id).first()
    pet_counts = {
        "total": Pet.query.filter(Pet.shelter_id == user.user_id, Pet.status != "Removed").count(),
        "available": Pet.query.filter_by(shelter_id=user.user_id, status="Available").count(),
        "pending": Pet.query.filter_by(shelter_id=user.user_id, status="Pending").count(),
        "adopted": Pet.query.filter_by(shelter_id=user.user_id, status="Adopted").count(),
        "open_apps": AdoptionApplication.query.filter(
            AdoptionApplication.shelter_id == user.user_id,
            AdoptionApplication.status.in_(["Submitted", "Under Review", "PENDING"]),
        ).count(),
    }
    recent_apps = (
        AdoptionApplication.query.filter_by(shelter_id=user.user_id)
        .order_by(AdoptionApplication.submitted_at.desc())
        .limit(6)
        .all()
    )
    upcoming_appts = (
        Appointment.query.filter_by(veterinary_id=user.user_id)
        .filter(Appointment.status.in_(["SCHEDULED", "CONFIRMED", "RESCHEDULED"]))
        .order_by(Appointment.appointment_date.asc(), Appointment.appointment_time.asc())
        .limit(6)
        .all()
    )
    return render_template(
        "shelter/dashboard.html",
        stats=pet_counts,
        recent_apps=recent_apps,
        upcoming_appts=upcoming_appts,
        verification=ver,
    )


@app.route("/shelter/pets")
@roles_required("SHELTER", "VETERINARY")
def shelter_pets():
    user = get_current_user()
    gate = _require_verified_shelter(user)
    if gate:
        return gate
    status_filter = clean_text(request.args.get("status"), 20)
    q = clean_text(request.args.get("q"), 80)

    query = Pet.query.filter(Pet.shelter_id == user.user_id, Pet.status != "Removed")
    if status_filter in ("Available", "Pending", "Adopted"):
        query = query.filter_by(status=status_filter)
    if q:
        query = query.filter(or_(Pet.name.ilike(f"%{q}%"), Pet.breed.ilike(f"%{q}%")))

    pets = query.order_by(Pet.created_at.desc()).all()
    return render_template(
        "shelter/pets.html", pets=pets, status_filter=status_filter, q=q
    )


@app.route("/shelter/pets/new", methods=["GET", "POST"])
@app.route("/shelter/pets/<int:pet_id>/edit", methods=["GET", "POST"])
@roles_required("SHELTER", "VETERINARY")
def shelter_pet_form(pet_id: int | None = None):
    user = get_current_user()
    gate = _require_verified_shelter(user)
    if gate:
        return gate
    pet = None
    if pet_id:
        pet = Pet.query.get_or_404(pet_id)
        if pet.shelter_id != user.user_id:
            abort(403)

    if request.method == "POST":
        err = csrf_protect()
        if err:
            return err

        data, errors = validate_pet_form(request.form)

        # Validate medical certificate PDF (optional)
        cert_file = request.files.get("medical_certificate")
        ok, cert_err, cert_ext = validate_uploaded_file(
            cert_file, ALLOWED_PDF_EXTS, "Medical certificate", required=False
        )
        if not ok:
            errors["medical_certificate"] = cert_err

        # Validate pet photos (multiple supported)
        uploaded_photos = [
            f for f in request.files.getlist("photos") if f and f.filename and f.filename.strip()
        ]
        validated_photos = []
        for idx, photo in enumerate(uploaded_photos, start=1):
            p_ok, p_err, p_ext = validate_uploaded_file(
                photo, ALLOWED_IMAGE_EXTS, f"Pet photo #{idx}", required=False
            )
            if not p_ok:
                errors["photos"] = p_err
                break
            validated_photos.append((photo, p_ext))

        if errors:
            for msg in errors.values():
                flash(msg, "error")
            return render_template("shelter/pet_form.html", pet=pet, form_data=request.form, errors=errors)

        is_new = pet is None
        if is_new:
            pet = Pet(shelter_id=user.user_id, **data)
            db.session.add(pet)
            db.session.flush()
        else:
            for key, val in data.items():
                setattr(pet, key, val)

        if cert_ext:
            stored_cert, _ = save_validated_file(
                cert_file, os.path.join(PUBLIC_UPLOADS_DIR, "certificates"), cert_ext, prefix="cert_"
            )
            pet.medical_certificate = f"uploads/certificates/{stored_cert}"

        has_primary = any(p.is_primary for p in pet.photos)
        for photo, p_ext in validated_photos:
            stored_img, _ = save_validated_file(
                photo, os.path.join(PUBLIC_UPLOADS_DIR, "pets"), p_ext, prefix="pet_"
            )
            db.session.add(
                PetPhoto(
                    pet_id=pet.pet_id,
                    photo_url=f"uploads/pets/{stored_img}",
                    is_primary=not has_primary,
                )
            )
            has_primary = True

        db.session.commit()
        action = "create_pet" if is_new else "update_pet"
        log_action(user, action, f"{'Added' if is_new else 'Updated'} pet {pet.name} (#{pet.pet_id}).")
        flash(f"{pet.name} has been {'added' if is_new else 'updated'}!", "success")
        return redirect(url_for("shelter_pets"))

    return render_template("shelter/pet_form.html", pet=pet, form_data={}, errors={})


@app.route("/shelter/pets/<int:pet_id>/photos/<int:photo_id>/primary", methods=["POST"])
@roles_required("SHELTER", "VETERINARY")
def set_primary_pet_photo(pet_id: int, photo_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    pet = Pet.query.get_or_404(pet_id)
    if pet.shelter_id != user.user_id:
        abort(403)
    for ph in pet.photos:
        ph.is_primary = ph.photo_id == photo_id
    db.session.commit()
    flash("Primary photo updated.", "success")
    return redirect(url_for("shelter_pet_form", pet_id=pet_id))


@app.route("/shelter/pets/<int:pet_id>/photos/<int:photo_id>/delete", methods=["POST"])
@roles_required("SHELTER", "VETERINARY")
def delete_pet_photo(pet_id: int, photo_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    pet = Pet.query.get_or_404(pet_id)
    if pet.shelter_id != user.user_id:
        abort(403)
    photo = PetPhoto.query.filter_by(photo_id=photo_id, pet_id=pet_id).first_or_404()
    if photo.photo_url.startswith("uploads/"):
        disk_path = os.path.join(BASE_DIR, "static", photo.photo_url.replace("/", os.sep))
        if os.path.isfile(disk_path):
            os.remove(disk_path)
    db.session.delete(photo)
    db.session.commit()
    flash("Photo removed.", "info")
    return redirect(url_for("shelter_pet_form", pet_id=pet_id))


@app.route("/shelter/pets/<int:pet_id>/delete", methods=["POST"])
@roles_required("SHELTER", "VETERINARY", "ADMIN")
def delete_pet(pet_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    pet = Pet.query.get_or_404(pet_id)
    if user.role != "ADMIN" and pet.shelter_id != user.user_id:
        abort(403)

    mode = request.form.get("mode", "soft")
    name = pet.name
    if mode == "hard" and user.role == "ADMIN":
        db.session.delete(pet)
        log_action(user, "delete_pet_permanent", f"Permanently deleted pet {name} (#{pet_id}).")
        flash(f"{name} was permanently deleted.", "success")
    else:
        pet.status = "Removed"
        log_action(user, "remove_pet", f"Removed pet {name} (#{pet_id}) from listings.")
        flash(f"{name} has been removed from listings.", "info")
    db.session.commit()
    return redirect(request.referrer or url_for("shelter_pets"))


@app.route("/shelter/applications")
@roles_required("SHELTER", "VETERINARY")
def shelter_applications():
    user = get_current_user()
    status_filter = clean_text(request.args.get("status"), 30)
    pet_filter = request.args.get("pet", type=int)

    query = AdoptionApplication.query.filter_by(shelter_id=user.user_id)
    if status_filter:
        query = query.filter_by(status=status_filter)
    if pet_filter:
        query = query.filter_by(pet_id=pet_filter)

    apps = query.order_by(AdoptionApplication.submitted_at.desc()).all()
    my_pets = Pet.query.filter(Pet.shelter_id == user.user_id, Pet.status != "Removed").order_by(Pet.name.asc()).all()
    return render_template(
        "shelter/applications.html",
        applications=apps,
        my_pets=my_pets,
        status_filter=status_filter,
        pet_filter=pet_filter,
        focus_app=request.args.get("app", type=int),
    )


@app.route("/shelter/applications/<int:app_id>/review", methods=["POST"])
@roles_required("SHELTER", "VETERINARY", "ADMIN")
def review_application(app_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    application = AdoptionApplication.query.get_or_404(app_id)
    if user.role != "ADMIN" and application.shelter_id != user.user_id:
        abort(403)

    new_status = clean_text(request.form.get("status"), 30)
    note = clean_text(request.form.get("decision_note"), 1000)
    allowed = ("Under Review", "Validated", "Approved", "Rejected")
    if new_status not in allowed:
        flash("Invalid status transition.", "error")
        return redirect(request.referrer or url_for("shelter_applications"))

    application.status = new_status
    application.decision_note = note
    application.reviewed_at = utcnow()
    application.decided_by = user.user_id

    if new_status == "Validated":
        application.pet.status = "Pending"
    elif new_status == "Approved":
        application.pet.status = "Adopted"
    elif new_status == "Rejected" and application.pet.status == "Pending":
        other_active = AdoptionApplication.query.filter(
            AdoptionApplication.pet_id == application.pet_id,
            AdoptionApplication.application_id != application.application_id,
            AdoptionApplication.status.in_(["Validated", "Approved"]),
        ).first()
        if not other_active:
            application.pet.status = "Available"

    db.session.commit()
    log_action(user, "review_application", f"Set application #{app_id} status to {new_status}.")
    notify(
        application.adopter_id,
        f"APPLICATION_{new_status.upper().replace(' ', '_')}",
        f"Application {new_status}: {application.pet.name}",
        note or f"Your application status is now {new_status}.",
        url_for("adopter_applications"),
    )
    flash(f"Application #{app_id} updated to {new_status}.", "success")
    return redirect(request.referrer or url_for("shelter_applications"))


@app.route("/shelter/appointments")
@roles_required("SHELTER", "VETERINARY")
def shelter_appointments():
    user = get_current_user()
    appointments = (
        Appointment.query.filter_by(veterinary_id=user.user_id)
        .order_by(Appointment.appointment_date.desc(), Appointment.appointment_time.desc())
        .all()
    )
    eligible_apps = (
        AdoptionApplication.query.filter(
            AdoptionApplication.shelter_id == user.user_id,
            AdoptionApplication.status.in_(["Under Review", "Validated", "Approved"]),
        )
        .order_by(AdoptionApplication.submitted_at.desc())
        .all()
    )
    return render_template(
        "shelter/appointments.html",
        appointments=appointments,
        eligible_apps=eligible_apps,
        today=datetime.now().date().isoformat(),
    )


@app.route("/appointments/create", methods=["POST"])
@roles_required("SHELTER", "VETERINARY", "ADMIN")
def create_appointment():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    app_id = request.form.get("application_id", type=int)
    date_str = clean_text(request.form.get("appointment_date"), 20)
    time_str = clean_text(request.form.get("appointment_time"), 10)
    appt_type = clean_text(request.form.get("appointment_type"), 80) or "Veterinary Consultation"
    notes = clean_text(request.form.get("notes"), 500)

    application = AdoptionApplication.query.get_or_404(app_id)
    if user.role != "ADMIN" and application.shelter_id != user.user_id:
        abort(403)

    try:
        appt_date = datetime.strptime(date_str, "%Y-%m-%d").date()
        appt_time = datetime.strptime(time_str, "%H:%M").time()
    except ValueError:
        flash("Enter a valid date and time for the appointment.", "error")
        return redirect(request.referrer or url_for("shelter_appointments"))

    try:
        appt = Appointment(
            application_id=application.application_id,
            pet_id=application.pet_id,
            adopter_id=application.adopter_id,
            veterinary_id=application.shelter_id,
            appointment_date=appt_date,
            appointment_time=appt_time,
            appointment_type=appt_type,
            notes=notes,
            status="SCHEDULED",
        )
        db.session.add(appt)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("That exact appointment slot is already booked.", "error")
        return redirect(request.referrer or url_for("shelter_appointments"))

    log_action(user, "create_appointment", f"Scheduled appointment #{appt.appointment_id} for application #{app_id}.")
    notify(
        application.adopter_id,
        "APPOINTMENT_SCHEDULED",
        f"Appointment scheduled for {application.pet.name}",
        f"{appt_type} on {appt_date.strftime('%b %d, %Y')} at {appt_time.strftime('%I:%M %p')}.",
        url_for("adopter_applications"),
    )
    flash("Appointment scheduled!", "success")
    return redirect(request.referrer or url_for("shelter_appointments"))


@app.route("/appointments/<int:appt_id>/status", methods=["POST"])
@login_required
def update_appointment_status(appt_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    appt = Appointment.query.get_or_404(appt_id)
    if user.role != "ADMIN" and user.user_id not in (appt.adopter_id, appt.veterinary_id):
        abort(403)

    new_status = clean_text(request.form.get("status"), 20).upper()
    if new_status not in ("SCHEDULED", "CONFIRMED", "COMPLETED", "CANCELLED", "RESCHEDULED"):
        flash("Invalid appointment status.", "error")
        return redirect(request.referrer or dashboard_url_for(user))

    appt.status = new_status
    db.session.commit()
    log_action(user, "update_appointment", f"Updated appointment #{appt_id} to {new_status}.")
    target_uid = appt.adopter_id if user.user_id == appt.veterinary_id else appt.veterinary_id
    notify(
        target_uid,
        "APPOINTMENT_UPDATED",
        f"Appointment {new_status.title()}",
        f"Your {appt.appointment_type} for {appt.pet.name} is now {new_status}.",
        url_for("adopter_applications") if target_uid == appt.adopter_id else url_for("shelter_appointments"),
    )
    flash(f"Appointment marked {new_status}.", "success")
    return redirect(request.referrer or dashboard_url_for(user))


@app.route("/appointments/<int:appt_id>/delete", methods=["POST"])
@roles_required("SHELTER", "VETERINARY", "ADMIN")
def delete_appointment(appt_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    appt = Appointment.query.get_or_404(appt_id)
    if user.role != "ADMIN" and appt.veterinary_id != user.user_id:
        abort(403)
    db.session.delete(appt)
    db.session.commit()
    log_action(user, "delete_appointment", f"Deleted appointment #{appt_id}.")
    flash("Appointment deleted.", "info")
    return redirect(request.referrer or url_for("shelter_appointments"))


# ─────────────────────────────────────────────────────────────────────────────
# Admin Analytics Helper & Routes
# ─────────────────────────────────────────────────────────────────────────────

def compute_admin_analytics() -> dict:
    """Gather comprehensive, objective system metrics for admin views & exports."""
    total_pets_active = Pet.query.filter(Pet.status != "Removed").count()
    adopted_pets = Pet.query.filter_by(status="Adopted").count()
    total_apps = AdoptionApplication.query.count()
    approved_apps = AdoptionApplication.query.filter_by(status="Approved").count()
    avg_rating = db.session.query(func.avg(UserFeedback.rating)).scalar()
    seven_days_ago = utcnow() - timedelta(days=7)

    return {
        # User breakdown
        "users": User.query.count(),
        "active_users": User.query.filter_by(is_active=True).count(),
        "inactive_users": User.query.filter_by(is_active=False).count(),
        "adopters": User.query.filter_by(role="ADOPTER").count(),
        "shelters": User.query.filter(User.role.in_(["SHELTER", "VETERINARY"])).count(),
        "admins": User.query.filter_by(role="ADMIN").count(),
        "pending_shelters": User.query.filter(
            User.role.in_(["SHELTER", "VETERINARY"]), User.approval_status == "PENDING"
        ).count(),
        "approved_shelters": User.query.filter(
            User.role.in_(["SHELTER", "VETERINARY"]), User.approval_status == "APPROVED"
        ).count(),
        "new_users_7d": User.query.filter(User.created_at >= seven_days_ago).count(),
        # Pet breakdown
        "pets": total_pets_active,
        "pets_all": Pet.query.count(),
        "available_pets": Pet.query.filter_by(status="Available").count(),
        "pending_pets": Pet.query.filter_by(status="Pending").count(),
        "adopted_pets": adopted_pets,
        "removed_pets": Pet.query.filter_by(status="Removed").count(),
        "dogs_count": Pet.query.filter(Pet.species == "Dog", Pet.status != "Removed").count(),
        "cats_count": Pet.query.filter(Pet.species == "Cat", Pet.status != "Removed").count(),
        "vaccinated_pets": Pet.query.filter(Pet.is_vaccinated.is_(True), Pet.status != "Removed").count(),
        "neutered_pets": Pet.query.filter(Pet.is_neutered.is_(True), Pet.status != "Removed").count(),
        "adoption_rate": round((adopted_pets / total_pets_active) * 100, 1) if total_pets_active else 0.0,
        # Applications & Appointments
        "applications": total_apps,
        "apps_submitted": AdoptionApplication.query.filter(
            AdoptionApplication.status.in_(["Submitted", "PENDING"])
        ).count(),
        "apps_under_review": AdoptionApplication.query.filter_by(status="Under Review").count(),
        "apps_validated": AdoptionApplication.query.filter_by(status="Validated").count(),
        "apps_approved": approved_apps,
        "apps_rejected": AdoptionApplication.query.filter_by(status="Rejected").count(),
        "apps_cancelled": AdoptionApplication.query.filter(
            AdoptionApplication.status.in_(["Cancelled", "Withdrawn"])
        ).count(),
        "app_approval_rate": round((approved_apps / total_apps) * 100, 1) if total_apps else 0.0,
        "appointments": Appointment.query.count(),
        "appts_completed": Appointment.query.filter_by(status="COMPLETED").count(),
        "appts_scheduled": Appointment.query.filter(
            Appointment.status.in_(["SCHEDULED", "CONFIRMED", "RESCHEDULED"])
        ).count(),
        # Community, Engagement & Moderation
        "favorites": Favorite.query.count(),
        "conversations": Conversation.query.count(),
        "messages": Message.query.count(),
        "community_posts": CommunityPost.query.count(),
        "community_visible": CommunityPost.query.filter_by(is_hidden=False).count(),
        "community_hidden": CommunityPost.query.filter_by(is_hidden=True).count(),
        "community_comments": CommunityComment.query.count(),
        "posts_experience": CommunityPost.query.filter_by(post_type="EXPERIENCE").count(),
        "posts_inquiry": CommunityPost.query.filter_by(post_type="INQUIRY").count(),
        "posts_announcement": CommunityPost.query.filter_by(post_type="ANNOUNCEMENT").count(),
        "feedback_count": UserFeedback.query.count(),
        "feedback_public": UserFeedback.query.filter_by(is_public=True).count(),
        "feedback_avg_rating": round(float(avg_rating), 2) if avg_rating is not None else 0.0,
        "open_reports": AdminReport.query.filter_by(status="PENDING").count(),
        "open_community_reports": CommunityReport.query.filter_by(status="OPEN").count(),
        "pending_deletions": AccountDeletionRequest.query.filter_by(status="PENDING").count(),
        "audit_logs_total": AuditLog.query.count(),
        "audit_logs_7d": AuditLog.query.filter(AuditLog.created_at >= seven_days_ago).count(),
    }


@app.route("/admin/dashboard")
@roles_required("ADMIN")
def admin_dashboard():
    stats = compute_admin_analytics()
    recent_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(10).all()
    recent_apps = AdoptionApplication.query.order_by(AdoptionApplication.submitted_at.desc()).limit(6).all()
    recent_users = User.query.order_by(User.created_at.desc()).limit(6).all()
    recent_posts = CommunityPost.query.order_by(CommunityPost.created_at.desc()).limit(5).all()
    site_items = SiteContent.query.order_by(SiteContent.content_key.asc()).all()
    return render_template(
        "admin/dashboard.html",
        stats=stats,
        recent_logs=recent_logs,
        recent_apps=recent_apps,
        recent_users=recent_users,
        recent_posts=recent_posts,
        site_items=site_items,
    )


@app.route("/admin/users")
@roles_required("ADMIN")
def admin_users():
    role_filter = clean_text(request.args.get("role"), 20).upper()
    q = clean_text(request.args.get("q"), 80)

    query = User.query
    if role_filter in ("ADOPTER", "SHELTER", "VETERINARY", "ADMIN"):
        query = query.filter_by(role=role_filter)
    if q:
        query = query.filter(or_(User.username.ilike(f"%{q}%"), User.email.ilike(f"%{q}%")))

    users = query.order_by(User.created_at.desc()).all()
    return render_template("admin/users.html", users=users, role_filter=role_filter, q=q)


@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("ADMIN")
def admin_toggle_user(user_id: int):
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    target = User.query.get_or_404(user_id)
    if target.user_id == admin.user_id:
        flash("You cannot deactivate your own admin account.", "warning")
        return redirect(url_for("admin_users"))
    target.is_active = not target.is_active
    db.session.commit()
    state = "activated" if target.is_active else "deactivated"
    log_action(admin, "toggle_user", f"{state.title()} user {target.username} (#{user_id}).")
    flash(f"User {target.username} {state}.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@roles_required("ADMIN")
def admin_delete_user(user_id: int):
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    target = User.query.get_or_404(user_id)
    if target.user_id == admin.user_id:
        flash("You cannot delete your own admin account.", "warning")
        return redirect(url_for("admin_users"))
    username = target.username
    db.session.delete(target)
    db.session.commit()
    log_action(admin, "delete_user", f"Deleted user {username} (#{user_id}).")
    flash(f"User {username} deleted.", "info")
    return redirect(url_for("admin_users"))


@app.route("/admin/verifications")
@roles_required("ADMIN")
def admin_verifications():
    status_filter = clean_text(request.args.get("status"), 20).upper()
    shelters = (
        User.query.filter(User.role.in_(["SHELTER", "VETERINARY"]))
        .order_by(User.approval_status.desc(), User.created_at.desc())
        .all()
    )
    records = {
        v.shelter_id: v
        for v in ShelterVerification.query.order_by(ShelterVerification.updated_at.asc()).all()
    }
    counts = {"ALL": len(shelters), "PENDING": 0, "UNDER_REVIEW": 0, "INFO_REQUESTED": 0, "APPROVED": 0, "REJECTED": 0}
    items = []
    for s in shelters:
        rec = records.get(s.user_id)
        eff_status = rec.status if rec else s.approval_status
        counts[eff_status] = counts.get(eff_status, 0) + 1
        if status_filter and eff_status != status_filter:
            continue
        items.append({
            "user": s,
            "rec": rec,
            "eff_status": eff_status,
            "data": parse_screening(rec.application_data) if rec else {},
            "checklist": parse_screening(rec.admin_checklist) if rec else {},
        })
    return render_template(
        "admin/verifications.html",
        items=items,
        counts=counts,
        status_filter=status_filter,
    )


@app.route("/admin/verifications/<int:user_id>/decide", methods=["POST"])
@roles_required("ADMIN")
def admin_decide_verification(user_id: int):
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    target = User.query.get_or_404(user_id)
    decision = clean_text(request.form.get("decision"), 20).upper()
    remarks = clean_text(request.form.get("remarks"), 1000)
    if decision not in ("APPROVED", "UNDER_REVIEW", "INFO_REQUESTED", "REJECTED", "PENDING"):
        flash("Invalid verification decision.", "error")
        return redirect(url_for("admin_verifications"))

    checklist_state = {
        key: request.form.get(f"check_{key}") == "1"
        for key, _label in SHELTER_VERIFICATION_CHECKLIST
    }

    target.approval_status = "APPROVED" if decision == "APPROVED" else (
        "REJECTED" if decision == "REJECTED" else "PENDING"
    )
    if target.shelter_profile:
        target.shelter_profile.is_verified = decision == "APPROVED"

    ver = ShelterVerification.query.filter_by(shelter_id=target.user_id).first()
    if not ver:
        ver = ShelterVerification(shelter_id=target.user_id)
        db.session.add(ver)
    ver.status = decision
    ver.remarks = remarks
    ver.admin_checklist = json.dumps(checklist_state)
    ver.reviewed_by = admin.user_id
    ver.reviewed_at = utcnow()
    db.session.commit()

    log_action(admin, "verify_shelter", f"Set {target.username} verification to {decision}.")
    notify(
        target.user_id,
        "VERIFICATION_UPDATE",
        f"Shelter Verification: {decision.replace('_', ' ').title()}",
        remarks or f"Your shelter verification status has been updated to {decision.replace('_', ' ')}.",
        url_for("shelter_verification"),
    )
    flash(f"{target.display_name} marked {decision.replace('_', ' ')}.", "success")
    return redirect(url_for("admin_verifications"))


@app.route("/admin/export/verifications")
@roles_required("ADMIN")
def admin_export_verifications_csv():
    vers = ShelterVerification.query.order_by(ShelterVerification.updated_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Verification ID", "Shelter User", "Shelter Name", "Org Type", "Registration No",
        "Representative", "Email", "Phone", "City", "Capacity", "Docs Submitted",
        "Checklist Passed", "Status", "Remarks", "Updated At (UTC)"
    ])
    for v in vers:
        d = parse_screening(v.application_data)
        ch = parse_screening(v.admin_checklist)
        docs_cnt = len(d.get("documents") or {})
        passed = sum(1 for val in ch.values() if val)
        writer.writerow([
            v.verification_id,
            v.shelter_user.username if v.shelter_user else "",
            d.get("shelter_name") or (v.shelter_user.display_name if v.shelter_user else ""),
            d.get("org_type", ""),
            d.get("registration_no", ""),
            d.get("rep_name", ""),
            d.get("contact_email", ""),
            d.get("phone", ""),
            d.get("city", ""),
            d.get("capacity", ""),
            docs_cnt,
            f"{passed}/{len(SHELTER_VERIFICATION_CHECKLIST)}",
            v.status,
            v.remarks or "",
            v.updated_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_shelter_verifications.csv"},
    )


@app.route("/admin/pets")
@roles_required("ADMIN")
def admin_pets():
    status_filter = clean_text(request.args.get("status"), 20)
    q = clean_text(request.args.get("q"), 80)
    query = Pet.query
    if status_filter in ("Available", "Pending", "Adopted", "Removed"):
        query = query.filter_by(status=status_filter)
    if q:
        query = query.filter(or_(Pet.name.ilike(f"%{q}%"), Pet.breed.ilike(f"%{q}%")))
    pets = query.order_by(Pet.created_at.desc()).all()
    return render_template("admin/pets.html", pets=pets, status_filter=status_filter, q=q)


@app.route("/admin/reports")
@roles_required("ADMIN")
def admin_reports():
    stats = compute_admin_analytics()
    reports = AdminReport.query.order_by(AdminReport.created_at.desc()).all()
    community_reports = CommunityReport.query.order_by(CommunityReport.created_at.desc()).all()
    community_posts = CommunityPost.query.order_by(CommunityPost.created_at.desc()).all()
    feedbacks = UserFeedback.query.order_by(UserFeedback.created_at.desc()).all()
    deletions = AccountDeletionRequest.query.order_by(AccountDeletionRequest.requested_at.desc()).all()
    users = User.query.order_by(User.created_at.desc()).all()
    appointments = Appointment.query.order_by(Appointment.appointment_date.desc()).all()
    return render_template(
        "admin/reports.html",
        stats=stats,
        reports=reports,
        community_reports=community_reports,
        community_posts=community_posts,
        feedbacks=feedbacks,
        deletions=deletions,
        users=users,
        appointments=appointments,
    )


@app.route("/admin/reports/<int:report_id>/resolve", methods=["POST"])
@roles_required("ADMIN")
def admin_resolve_report(report_id: int):
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    rep = AdminReport.query.get_or_404(report_id)
    status = clean_text(request.form.get("status"), 20).upper()
    note = clean_text(request.form.get("admin_note"), 500)
    if status not in ("RESOLVED", "DISMISSED", "PENDING"):
        flash("Invalid status.", "error")
        return redirect(url_for("admin_reports"))
    rep.status = status
    rep.admin_note = note
    rep.reviewed_by = admin.user_id
    rep.reviewed_at = utcnow()
    db.session.commit()
    log_action(admin, "resolve_report", f"Updated admin report #{report_id} to {status}.")
    flash("Report updated.", "success")
    return redirect(url_for("admin_reports"))


@app.route("/admin/community-reports/<int:report_id>/resolve", methods=["POST"])
@roles_required("ADMIN")
def admin_resolve_community_report(report_id: int):
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    rep = CommunityReport.query.get_or_404(report_id)
    action = clean_text(request.form.get("action"), 20).lower()
    if action == "hide" and rep.post:
        rep.post.is_hidden = True
        rep.status = "RESOLVED"
    elif action == "resolve":
        rep.status = "RESOLVED"
    else:
        rep.status = "DISMISSED"
    rep.resolved_by = admin.user_id
    rep.resolved_at = utcnow()
    db.session.commit()
    log_action(admin, "moderate_community", f"Handled community report #{report_id} ({action}).")
    flash("Community report processed.", "success")
    return redirect(url_for("admin_reports"))


@app.route("/admin/site-content", methods=["POST"])
@roles_required("ADMIN")
def admin_update_site_content():
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    key = clean_text(request.form.get("content_key"), 100)
    value = clean_text(request.form.get("content_value"), 2000)
    if not key or not value:
        flash("Both key and content value are required.", "error")
        return redirect(url_for("admin_dashboard"))
    row = db.session.get(SiteContent, key)
    if row:
        row.content_value = value
        row.updated_by = admin.user_id
    else:
        db.session.add(SiteContent(content_key=key, content_value=value, updated_by=admin.user_id))
    db.session.commit()
    log_action(admin, "update_site_content", f"Updated site content key '{key}'.")
    flash(f"Updated '{key}'.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/site-content/delete", methods=["POST"])
@roles_required("ADMIN")
def admin_delete_site_content():
    err = csrf_protect()
    if err:
        return err
    admin = get_current_user()
    key = clean_text(request.form.get("content_key"), 100)
    row = db.session.get(SiteContent, key)
    if row:
        db.session.delete(row)
        db.session.commit()
        log_action(admin, "delete_site_content", f"Deleted site content key '{key}'.")
        flash(f"Deleted '{key}'.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/audit-logs")
@roles_required("ADMIN")
def admin_audit_logs():
    action_filter = clean_text(request.args.get("action"), 80)
    role_filter = clean_text(request.args.get("role"), 30).upper()
    q = clean_text(request.args.get("q"), 80)

    query = AuditLog.query
    if action_filter:
        query = query.filter(AuditLog.action.ilike(f"%{action_filter}%"))
    if role_filter:
        query = query.filter_by(role=role_filter)
    if q:
        query = query.filter(or_(AuditLog.username.ilike(f"%{q}%"), AuditLog.details.ilike(f"%{q}%")))

    logs = query.order_by(AuditLog.created_at.desc()).limit(250).all()
    return render_template(
        "admin/audit_logs.html",
        logs=logs,
        action_filter=action_filter,
        role_filter=role_filter,
        q=q,
    )


@app.route("/admin/export/summary")
@roles_required("ADMIN")
def admin_export_summary_csv():
    stats = compute_admin_analytics()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Metric", "Value", "Generated At (UTC)"])
    ts = utcnow().isoformat()
    for key, val in stats.items():
        writer.writerow([key.replace("_", " ").title(), val, ts])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_summary_statistics.csv"},
    )


@app.route("/admin/export/users")
@roles_required("ADMIN")
def admin_export_users_csv():
    users = User.query.order_by(User.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "User ID", "Username", "Display Name", "Email", "Role", "Approval Status",
        "Active", "Pets Listed", "Applications Submitted", "Community Posts",
        "Feedback Count", "Created At (UTC)"
    ])
    for u in users:
        writer.writerow([
            u.user_id,
            u.username,
            u.display_name,
            u.email,
            u.role_label,
            u.approval_status,
            "Yes" if u.is_active else "No",
            u.pets.count(),
            AdoptionApplication.query.filter_by(adopter_id=u.user_id).count(),
            CommunityPost.query.filter_by(user_id=u.user_id).count(),
            UserFeedback.query.filter_by(user_id=u.user_id).count(),
            u.created_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_users.csv"},
    )


@app.route("/admin/export/pets")
@roles_required("ADMIN")
def admin_export_pets_csv():
    pets = Pet.query.order_by(Pet.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Pet ID", "Name", "Species", "Breed", "Age (Months)", "Sex", "Size",
        "Color", "Vaccinated", "Spayed/Neutered", "Status", "Shelter",
        "Applications", "Favorites", "Photos", "Has Medical PDF", "Created At (UTC)"
    ])
    for p in pets:
        writer.writerow([
            p.pet_id,
            p.name,
            p.species,
            p.breed or "",
            p.age_months,
            p.sex,
            p.size,
            p.color or "",
            "Yes" if p.is_vaccinated else "No",
            "Yes" if p.is_neutered else "No",
            p.status,
            p.shelter_user.display_name if p.shelter_user else "",
            p.applications.count(),
            p.favorites.count(),
            len(p.photos),
            "Yes" if p.medical_certificate else "No",
            p.created_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_pets.csv"},
    )


@app.route("/admin/export/appointments")
@roles_required("ADMIN")
def admin_export_appointments_csv():
    appts = Appointment.query.order_by(Appointment.appointment_date.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Appointment ID", "Application ID", "Pet", "Adopter", "Shelter",
        "Date", "Time", "Type", "Status", "Notes", "Created At (UTC)"
    ])
    for ap in appts:
        writer.writerow([
            ap.appointment_id,
            ap.application_id,
            ap.pet.name if ap.pet else "",
            ap.adopter.display_name if ap.adopter else "",
            ap.veterinary.display_name if ap.veterinary else "",
            ap.appointment_date.isoformat(),
            ap.appointment_time.strftime("%H:%M"),
            ap.appointment_type,
            ap.status,
            ap.notes or "",
            ap.created_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_appointments.csv"},
    )


@app.route("/admin/export/community")
@roles_required("ADMIN")
def admin_export_community_csv():
    posts = CommunityPost.query.order_by(CommunityPost.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Post ID", "Author", "Role", "Category", "Title", "Body",
        "Pinned", "Hidden", "Comments", "Reports", "Has Photo", "Created At (UTC)"
    ])
    for post in posts:
        report_cnt = CommunityReport.query.filter_by(post_id=post.post_id).count()
        writer.writerow([
            post.post_id,
            post.author.username if post.author else "",
            post.author.role_label if post.author else "",
            post.post_type,
            post.title,
            post.body,
            "Yes" if post.is_pinned else "No",
            "Yes" if post.is_hidden else "No",
            len(post.comments),
            report_cnt,
            "Yes" if post.photo_url else "No",
            post.created_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_community.csv"},
    )


@app.route("/admin/export/feedback")
@roles_required("ADMIN")
def admin_export_feedback_csv():
    items = UserFeedback.query.order_by(UserFeedback.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Feedback ID", "Author", "Role", "Rating", "Title", "Message", "Public", "Created At (UTC)"
    ])
    for fb in items:
        writer.writerow([
            fb.feedback_id,
            fb.author.display_name if fb.author else "",
            fb.author.role_label if fb.author else "",
            fb.rating,
            fb.title,
            fb.message,
            "Yes" if fb.is_public else "No",
            fb.created_at.isoformat(),
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_feedback.csv"},
    )


@app.route("/admin/audit-logs/export")
@app.route("/admin/export/audit-logs")
@roles_required("ADMIN")
def admin_export_audit_csv():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(2000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp (UTC)", "User", "Role", "Action", "Details", "IP"])
    for log in logs:
        writer.writerow([
            log.id,
            log.created_at.isoformat(),
            log.username or "",
            log.role or "",
            log.action,
            log.details,
            log.ip_address or "",
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_audit_logs.csv"},
    )


@app.route("/admin/reports/export")
@app.route("/admin/export/applications")
@roles_required("ADMIN")
def admin_export_reports_csv():
    apps = AdoptionApplication.query.order_by(AdoptionApplication.submitted_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Application ID", "Pet", "Species", "Adopter", "Adopter Email", "Shelter",
        "Applicant Type", "Residence", "Income Bracket", "Documents Attached",
        "Status", "Decision Note", "Submitted At (UTC)", "Reviewed At (UTC)"
    ])
    for a in apps:
        sc = parse_screening(a.screening_responses)
        docs_count = len(sc.get("documents") or {})
        writer.writerow([
            a.application_id,
            a.pet.name if a.pet else "",
            a.pet.species if a.pet else "",
            a.adopter.display_name if a.adopter else "",
            a.adopter.email if a.adopter else "",
            a.shelter.display_name if a.shelter else "",
            sc.get("app_type", ""),
            sc.get("residence_status", ""),
            sc.get("income", ""),
            docs_count,
            a.status,
            a.decision_note or "",
            a.submitted_at.isoformat(),
            a.reviewed_at.isoformat() if a.reviewed_at else "",
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=pawadopt_applications_report.csv"},
    )


@app.route("/admin/export/full-json")
@roles_required("ADMIN")
def admin_export_full_json():
    """Objective JSON snapshot of platform statistics & sanitized data for research/reporting."""
    payload = {
        "generated_at_utc": utcnow().isoformat(),
        "statistics": compute_admin_analytics(),
        "users": [
            {
                "user_id": u.user_id,
                "username": u.username,
                "role": u.role_label,
                "approval_status": u.approval_status,
                "is_active": u.is_active,
                "created_at": u.created_at.isoformat(),
            }
            for u in User.query.order_by(User.user_id.asc()).all()
        ],
        "pets": [
            {
                "pet_id": p.pet_id,
                "name": p.name,
                "species": p.species,
                "breed": p.breed,
                "age_months": p.age_months,
                "size": p.size,
                "status": p.status,
                "is_vaccinated": p.is_vaccinated,
                "is_neutered": p.is_neutered,
                "applications_count": p.applications.count(),
                "favorites_count": p.favorites.count(),
            }
            for p in Pet.query.order_by(Pet.pet_id.asc()).all()
        ],
        "community_posts": [
            {
                "post_id": post.post_id,
                "author": post.author.username if post.author else None,
                "post_type": post.post_type,
                "title": post.title,
                "comment_count": len(post.comments),
                "is_pinned": post.is_pinned,
                "is_hidden": post.is_hidden,
                "created_at": post.created_at.isoformat(),
            }
            for post in CommunityPost.query.order_by(CommunityPost.created_at.desc()).all()
        ],
        "feedback": [
            {
                "feedback_id": fb.feedback_id,
                "rating": fb.rating,
                "title": fb.title,
                "is_public": fb.is_public,
                "created_at": fb.created_at.isoformat(),
            }
            for fb in UserFeedback.query.order_by(UserFeedback.created_at.desc()).all()
        ],
    }
    return Response(
        json.dumps(payload, indent=2, ensure_ascii=False),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=pawadopt_analytics_snapshot.json"},
    )


# ─────────────────────────────────────────────────────────────────────────────
# Shared Routes (Messages, Notifications, Community, Profile, Feedback, UI)
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/messages")
@login_required
def messages_inbox():
    user = get_current_user()
    convs = (
        Conversation.query.filter(
            or_(Conversation.adopter_id == user.user_id, Conversation.shelter_id == user.user_id)
        )
        .order_by(Conversation.updated_at.desc())
        .all()
    )
    if user.role == "ADMIN":
        convs = Conversation.query.order_by(Conversation.updated_at.desc()).limit(50).all()

    active_id = request.args.get("conv", type=int) or (convs[0].conversation_id if convs else None)
    active_conv = None
    thread = []
    if active_id:
        active_conv = db.session.get(Conversation, active_id)
        if active_conv and (
            user.role == "ADMIN" or user.user_id in (active_conv.adopter_id, active_conv.shelter_id)
        ):
            thread = active_conv.messages.all()
            # Mark incoming messages as read
            Message.query.filter_by(
                conversation_id=active_conv.conversation_id, receiver_id=user.user_id, is_read=False
            ).update({"is_read": True})
            db.session.commit()
        else:
            active_conv = None

    # Allow starting a new message with shelters/adopters
    contacts = []
    if user.role == "ADOPTER":
        contacts = User.query.filter(
            User.role.in_(["SHELTER", "VETERINARY"]), User.approval_status == "APPROVED"
        ).all()
    elif user.is_shelter_role or user.role == "ADMIN":
        contacts = User.query.filter_by(role="ADOPTER", is_active=True).all()

    return render_template(
        "shared/messages.html",
        conversations=convs,
        active_conv=active_conv,
        thread=thread,
        contacts=contacts,
    )


@app.route("/messages/start", methods=["POST"])
@login_required
def start_conversation():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    target_id = request.form.get("target_id", type=int)
    pet_id = request.form.get("pet_id", type=int)
    target = User.query.get_or_404(target_id)

    if user.role == "ADOPTER":
        adopter_id, shelter_id = user.user_id, target.user_id
    else:
        adopter_id, shelter_id = target.user_id, user.user_id

    conv = Conversation.query.filter_by(adopter_id=adopter_id, shelter_id=shelter_id).first()
    if not conv:
        conv = Conversation(adopter_id=adopter_id, shelter_id=shelter_id, pet_id=pet_id)
        db.session.add(conv)
        db.session.commit()
    return redirect(url_for("messages_inbox", conv=conv.conversation_id))


@app.route("/messages/<int:conv_id>/send", methods=["POST"])
@login_required
def send_message(conv_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    conv = Conversation.query.get_or_404(conv_id)
    if user.role != "ADMIN" and user.user_id not in (conv.adopter_id, conv.shelter_id):
        abort(403)
    text_body = clean_text(request.form.get("message_text"), 2000)
    if not text_body:
        flash("Message cannot be empty.", "warning")
        return redirect(url_for("messages_inbox", conv=conv_id))

    receiver_id = conv.shelter_id if user.user_id == conv.adopter_id else conv.adopter_id
    db.session.add(
        Message(
            conversation_id=conv.conversation_id,
            sender_id=user.user_id,
            receiver_id=receiver_id,
            message_text=text_body,
        )
    )
    conv.updated_at = utcnow()
    db.session.commit()
    notify(
        receiver_id,
        "NEW_MESSAGE",
        f"New message from {user.display_name}",
        text_body[:120],
        url_for("messages_inbox", conv=conv.conversation_id),
    )
    return redirect(url_for("messages_inbox", conv=conv_id))


@app.route("/messages/item/<int:msg_id>/delete", methods=["POST"])
@login_required
def delete_message(msg_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    msg = Message.query.get_or_404(msg_id)
    if user.role != "ADMIN" and msg.sender_id != user.user_id:
        abort(403)
    conv_id = msg.conversation_id
    db.session.delete(msg)
    db.session.commit()
    flash("Message deleted.", "info")
    return redirect(url_for("messages_inbox", conv=conv_id))


@app.route("/notifications")
@login_required
def notifications_page():
    user = get_current_user()
    items = (
        Notification.query.filter_by(user_id=user.user_id)
        .order_by(Notification.created_at.desc())
        .limit(100)
        .all()
    )
    return render_template("shared/notifications.html", notifications=items)


@app.route("/notifications/mark-all-read", methods=["POST"])
@login_required
def mark_all_notifications_read():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    Notification.query.filter_by(user_id=user.user_id, is_read=False).update({"is_read": True})
    db.session.commit()
    flash("All notifications marked as read.", "success")
    return redirect(url_for("notifications_page"))


@app.route("/notifications/<int:notif_id>/read", methods=["POST"])
@login_required
def mark_notification_read(notif_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    notif = Notification.query.filter_by(notification_id=notif_id, user_id=user.user_id).first_or_404()
    notif.is_read = True
    db.session.commit()
    if notif.link and notif.link.startswith("/"):
        return redirect(notif.link)
    return redirect(url_for("notifications_page"))


@app.route("/notifications/<int:notif_id>/delete", methods=["POST"])
@login_required
def delete_notification(notif_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    notif = Notification.query.filter_by(notification_id=notif_id, user_id=user.user_id).first_or_404()
    db.session.delete(notif)
    db.session.commit()
    return redirect(url_for("notifications_page"))


@app.route("/community")
@login_required
def community_feed():
    user = get_current_user()
    post_type = clean_text(request.args.get("type"), 20).upper()
    query = CommunityPost.query
    if user.role != "ADMIN":
        query = query.filter_by(is_hidden=False)
    if post_type in ("EXPERIENCE", "INQUIRY", "ANNOUNCEMENT"):
        query = query.filter_by(post_type=post_type)
    posts = query.order_by(CommunityPost.is_pinned.desc(), CommunityPost.created_at.desc()).all()
    return render_template("shared/community.html", posts=posts, post_type=post_type)


@app.route("/community/posts", methods=["POST"])
@login_required
def create_community_post():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    title = clean_text(request.form.get("title"), 160)
    body = clean_text(request.form.get("body"), 3000)
    post_type = clean_text(request.form.get("post_type"), 20).upper()
    if post_type not in ("EXPERIENCE", "INQUIRY", "ANNOUNCEMENT"):
        post_type = "INQUIRY"
    if post_type == "ANNOUNCEMENT" and user.role == "ADOPTER":
        post_type = "EXPERIENCE"

    if len(title) < 3 or len(body) < 10:
        flash("Post title (min 3 chars) and body (min 10 chars) are required.", "error")
        return redirect(url_for("community_feed"))

    photo_url = None
    photo = request.files.get("photo")
    ok, p_err, p_ext = validate_uploaded_file(photo, ALLOWED_IMAGE_EXTS, "Post photo", required=False)
    if not ok:
        flash(p_err, "error")
        return redirect(url_for("community_feed"))
    if p_ext:
        stored, _ = save_validated_file(
            photo, os.path.join(PUBLIC_UPLOADS_DIR, "community"), p_ext, prefix="post_"
        )
        photo_url = f"uploads/community/{stored}"

    post = CommunityPost(
        user_id=user.user_id,
        post_type=post_type,
        title=title,
        body=body,
        photo_url=photo_url,
    )
    db.session.add(post)
    db.session.commit()
    log_action(user, "create_post", f"Created community post #{post.post_id}.")
    flash("Post published to the community!", "success")
    return redirect(url_for("community_feed"))


@app.route("/community/posts/<int:post_id>/comment", methods=["POST"])
@login_required
def add_community_comment(post_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    post = CommunityPost.query.get_or_404(post_id)
    body = clean_text(request.form.get("body"), 1500)
    if len(body) < 2:
        flash("Comment cannot be empty.", "warning")
        return redirect(url_for("community_feed"))
    db.session.add(CommunityComment(post_id=post.post_id, user_id=user.user_id, body=body))
    post.comment_count = (post.comment_count or 0) + 1
    db.session.commit()
    flash("Comment added.", "success")
    return redirect(url_for("community_feed"))


@app.route("/community/posts/<int:post_id>/pin", methods=["POST"])
@roles_required("ADMIN")
def toggle_pin_post(post_id: int):
    err = csrf_protect()
    if err:
        return err
    post = CommunityPost.query.get_or_404(post_id)
    post.is_pinned = not post.is_pinned
    db.session.commit()
    flash("Post pin updated.", "success")
    return redirect(request.referrer or url_for("community_feed"))


@app.route("/community/posts/<int:post_id>/hide", methods=["POST"])
@roles_required("ADMIN")
def toggle_hide_post(post_id: int):
    err = csrf_protect()
    if err:
        return err
    post = CommunityPost.query.get_or_404(post_id)
    post.is_hidden = not post.is_hidden
    db.session.commit()
    log_action(get_current_user(), "moderate_post", f"{'Hid' if post.is_hidden else 'Restored'} post #{post_id}.")
    flash("Post visibility updated.", "success")
    return redirect(request.referrer or url_for("admin_reports"))


@app.route("/community/posts/<int:post_id>/delete", methods=["POST"])
@login_required
def delete_community_post(post_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    post = CommunityPost.query.get_or_404(post_id)
    if user.role != "ADMIN" and post.user_id != user.user_id:
        abort(403)
    db.session.delete(post)
    db.session.commit()
    log_action(user, "delete_post", f"Deleted community post #{post_id}.")
    flash("Post deleted.", "info")
    return redirect(url_for("community_feed"))


@app.route("/community/posts/<int:post_id>/report", methods=["POST"])
@login_required
def report_community_post(post_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    reason = clean_text(request.form.get("reason"), 500)
    if len(reason) < 5:
        flash("Please provide a brief reason for reporting.", "warning")
        return redirect(url_for("community_feed"))
    db.session.add(CommunityReport(post_id=post_id, reporter_id=user.user_id, reason=reason))
    db.session.commit()
    flash("Report submitted for admin review.", "info")
    return redirect(url_for("community_feed"))


@app.route("/feedback", methods=["POST"])
@login_required
def submit_feedback():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    rating = request.form.get("rating", type=int) or 5
    rating = max(1, min(5, rating))
    title = clean_text(request.form.get("title"), 120)
    message = clean_text(request.form.get("message"), 1000)
    is_public = request.form.get("is_public") == "1"

    if len(title) < 3 or len(message) < 10:
        flash("Please add a title and at least 10 characters for your feedback.", "error")
        return redirect(request.referrer or dashboard_url_for(user))

    db.session.add(
        UserFeedback(
            user_id=user.user_id,
            rating=rating,
            title=title,
            message=message,
            is_public=is_public,
        )
    )
    db.session.commit()
    log_action(user, "submit_feedback", f"Submitted {rating}-star feedback.")
    flash("Thank you for sharing your story!", "success")
    return redirect(request.referrer or dashboard_url_for(user))


@app.route("/feedback/<int:feedback_id>/delete", methods=["POST"])
@login_required
def delete_feedback(feedback_id: int):
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    fb = UserFeedback.query.get_or_404(feedback_id)
    if user.role != "ADMIN" and fb.user_id != user.user_id:
        abort(403)
    db.session.delete(fb)
    db.session.commit()
    flash("Feedback deleted.", "info")
    return redirect(request.referrer or dashboard_url_for(user))


@app.route("/report-issue", methods=["POST"])
@login_required
def submit_admin_report():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    category = clean_text(request.form.get("category"), 60) or "General"
    subject = clean_text(request.form.get("subject"), 150)
    details = clean_text(request.form.get("details"), 2000)
    if len(subject) < 3 or len(details) < 10:
        flash("Please include a subject and detailed description.", "error")
        return redirect(request.referrer or dashboard_url_for(user))
    db.session.add(
        AdminReport(
            user_id=user.user_id,
            role=user.role,
            category=category,
            subject=subject,
            details=details,
            source_page=clean_text(request.form.get("source_page"), 80) or "profile",
        )
    )
    db.session.commit()
    flash("Issue report sent to administrators.", "success")
    return redirect(request.referrer or dashboard_url_for(user))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    user = get_current_user()

    if request.method == "POST":
        err = csrf_protect()
        if err:
            return err

        action = request.form.get("action", "update_profile")
        if action == "change_password":
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""
            if not user.check_password(current_pw):
                flash("Current password is incorrect.", "error")
            elif len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "error")
            elif new_pw != confirm_pw:
                flash("New passwords do not match.", "error")
            else:
                user.set_password(new_pw)
                db.session.commit()
                log_action(user, "change_password", "Updated account password.")
                flash("Password updated successfully.", "success")
            return redirect(url_for("profile_page"))

        if action == "request_deletion":
            existing = AccountDeletionRequest.query.filter_by(user_id=user.user_id, status="PENDING").first()
            if not existing:
                db.session.add(
                    AccountDeletionRequest(
                        user_id=user.user_id,
                        requested_by_role=user.role,
                        scheduled_for=utcnow() + timedelta(days=7),
                        note=clean_text(request.form.get("note"), 250),
                    )
                )
                db.session.commit()
                log_action(user, "request_deletion", "Requested account deletion.")
                flash("Account deletion request submitted (7-day grace period).", "info")
            return redirect(url_for("profile_page"))

        if action == "cancel_deletion":
            req = AccountDeletionRequest.query.filter_by(user_id=user.user_id, status="PENDING").first()
            if req:
                req.status = "CANCELLED"
                req.cancelled_at = utcnow()
                db.session.commit()
                flash("Deletion request cancelled.", "success")
            return redirect(url_for("profile_page"))

        # Update avatar / logo
        avatar_file = request.files.get("avatar")
        avatar_path = None
        ok, a_err, a_ext = validate_uploaded_file(avatar_file, ALLOWED_IMAGE_EXTS, "Profile image", required=False)
        if not ok:
            flash(a_err, "error")
            return redirect(url_for("profile_page"))
        if a_ext:
            stored, _ = save_validated_file(
                avatar_file, os.path.join(PUBLIC_UPLOADS_DIR, "avatars"), a_ext, prefix="avatar_"
            )
            avatar_path = f"uploads/avatars/{stored}"

        if user.role == "ADOPTER":
            prof = user.adopter_profile or AdopterProfile(adopter_id=user.user_id)
            if not user.adopter_profile:
                db.session.add(prof)
            prof.full_name = clean_text(request.form.get("full_name"), 100)
            prof.phone = normalize_phone(request.form.get("phone"))
            prof.city = clean_text(request.form.get("city"), 100)
            prof.address = clean_text(request.form.get("address"), 500)
            prof.bio = clean_text(request.form.get("bio"), 1000)
            if avatar_path:
                prof.avatar_url = avatar_path
        elif user.is_shelter_role:
            prof = user.shelter_profile or ShelterProfile(
                shelter_id=user.user_id, shelter_name=user.username
            )
            if not user.shelter_profile:
                db.session.add(prof)
            prof.shelter_name = clean_text(request.form.get("shelter_name"), 150) or user.username
            prof.phone = normalize_phone(request.form.get("phone"))
            contact_email = clean_text(request.form.get("contact_email"), 150).lower()
            if contact_email:
                ok_em, err_em = validate_email_domain(contact_email)
                if not ok_em:
                    flash(err_em, "error")
                    return redirect(url_for("profile_page"))
                prof.contact_email = contact_email
            prof.city = clean_text(request.form.get("city"), 100)
            prof.address = clean_text(request.form.get("address"), 500)
            prof.website = clean_text(request.form.get("website"), 255)
            prof.description = clean_text(request.form.get("description"), 1500)
            if avatar_path:
                prof.logo_url = avatar_path

        db.session.commit()
        log_action(user, "update_profile", "Updated profile information.")
        flash("Profile saved!", "success")
        return redirect(url_for("profile_page"))

    pending_del = AccountDeletionRequest.query.filter_by(user_id=user.user_id, status="PENDING").first()
    return render_template("shared/profile.html", pending_deletion=pending_del)


@app.route("/customize", methods=["GET", "POST"])
@login_required
def customize_ui():
    user = get_current_user()
    pref = user.preferences
    if not pref:
        pref = UserPreference(user_id=user.user_id)
        db.session.add(pref)
        db.session.commit()

    if request.method == "POST":
        err = csrf_protect()
        if err:
            return err
        theme = clean_text(request.form.get("theme"), 20)
        accent = clean_text(request.form.get("accent_color"), 20)
        density = clean_text(request.form.get("density"), 20)
        pref.theme = theme if theme in ("light", "dark") else "light"
        pref.accent_color = accent if accent.startswith("#") and len(accent) == 7 else "#0c806c"
        pref.density = density if density in ("comfortable", "compact") else "comfortable"
        pref.show_greeting = request.form.get("show_greeting") == "1"
        pref.large_text = request.form.get("large_text") == "1"
        db.session.commit()
        flash("Display preferences saved!", "success")
        return redirect(url_for("customize_ui"))

    return render_template("shared/customize.html", pref=pref)


@app.route("/api/preferences/theme", methods=["POST"])
@login_required
def api_toggle_theme():
    err = csrf_protect()
    if err:
        return err
    user = get_current_user()
    pref = user.preferences or UserPreference(user_id=user.user_id)
    if not user.preferences:
        db.session.add(pref)
    pref.theme = "light" if pref.theme == "dark" else "dark"
    db.session.commit()
    return jsonify(success=True, theme=pref.theme)


# ─────────────────────────────────────────────────────────────────────────────
# Run App
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1")
