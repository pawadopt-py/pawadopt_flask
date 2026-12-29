"""Server-side validation helpers for PawAdopt Flask.

Provides strict, reusable validation with field-level error reporting for:
- Adoption application wizard (text fields + magic-byte file verification)
- Pet creation / editing forms
- Registration / profile updates
"""

import os
import re
import uuid
from datetime import date, datetime
from werkzeug.utils import secure_filename

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB per file

ALLOWED_IMAGE_EXTS = {"jpg", "jpeg", "png", "webp"}
ALLOWED_DOC_EXTS = {"pdf", "jpg", "jpeg", "png", "webp"}
ALLOWED_PDF_EXTS = {"pdf"}

PH_PHONE_RE = re.compile(r"^(?:\+?63|0)9\d{9}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

# Allowlist of trusted email domains for registration & contact emails.
# Extend via the ALLOWED_EMAIL_DOMAINS env var (comma-separated) without editing code.
DEFAULT_ALLOWED_EMAIL_DOMAINS = {
    "pawadopt.com",          # placeholder domain for PawAdopt
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.com.ph",
    "ymail.com",
    "proton.me",
    "protonmail.com",
    "proton.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "zoho.com",
    "pup.edu.ph",
    "iskolarngbayan.pup.edu.ph",
}


def get_allowed_email_domains() -> set[str]:
    extra_raw = os.environ.get("ALLOWED_EMAIL_DOMAINS", "")
    extra = {d.strip().lower().lstrip("@") for d in extra_raw.split(",") if d.strip()}
    return DEFAULT_ALLOWED_EMAIL_DOMAINS | extra


def validate_email_domain(email: str | None) -> tuple[bool, str | None]:
    """Validate email syntax and ensure its domain is on the allowed list.

    Returns (is_valid, error_message).
    """
    value = (email or "").strip().lower()
    if not value or not EMAIL_RE.match(value):
        return False, "Enter a valid email address."

    domain = value.rsplit("@", 1)[-1]
    allowed = get_allowed_email_domains()
    if domain not in allowed:
        common = "@gmail.com, @yahoo.com, @outlook.com, @proton.me, @icloud.com, or @pawadopt.com"
        return (
            False,
            f"Email domain '@{domain}' is not supported. Use a valid provider such as {common}.",
        )
    return True, None

INCOME_OPTIONS = [
    "₱15,000–30,000",
    "₱31,000–60,000",
    "₱61,000–90,000",
    "₱91,000+",
]
RESIDENCE_OPTIONS = ["Owned", "Rented", "Leased", "Mortgaged"]
CIVIL_STATUS_OPTIONS = ["Single", "Married", "Widowed", "Separated"]
SEX_OPTIONS = ["Male", "Female", "Prefer not to say"]
SICK_POLICY_OPTIONS = [
    "Bring to Veterinarian immediately",
    "Consult Online then visit Vet",
    "Self-medicate",
]
HOME_TYPE_OPTIONS = ["House with Yard", "House (No Yard)", "Condo / Apartment", "Townhouse", "Boarding / Dorm"]
ORG_TYPE_OPTIONS = [
    "Non-Profit Animal Shelter",
    "Community Rescue Group",
    "Local Government Pound / Facility",
    "Animal Sanctuary",
    "Foster Network",
]
SHELTER_VERIFICATION_CHECKLIST = [
    ("identity_verified", "Representative identity & valid ID verified"),
    ("registration_valid", "Permit / registration document appears valid"),
    ("facility_legitimate", "Premises photo confirms safe animal housing"),
    ("welfare_policy_ok", "Adoption screening & medical policies are adequate"),
    ("contact_verified", "Contact email, mobile & address are reachable"),
]


def clean_text(value: str | None, max_len: int = 500) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value)).strip()
    return cleaned[:max_len]


def normalize_phone(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[\s\-()]", "", str(value).strip())


def detect_magic_type(file_storage) -> str | None:
    """Inspect leading bytes of an uploaded file to prevent spoofed extensions."""
    stream = file_storage.stream
    pos = stream.tell()
    header = stream.read(16)
    stream.seek(pos)
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "webp"
    if header.startswith(b"%PDF-"):
        return "pdf"
    return None


def validate_uploaded_file(file_storage, allowed_exts: set[str], label: str, required: bool = False):
    """Validate file presence, size, extension, and magic bytes.

    Returns (is_valid, error_message, ext).
    """
    has_file = bool(file_storage and getattr(file_storage, "filename", "").strip())
    if not has_file:
        if required:
            return False, f"{label} is required.", None
        return True, None, None

    raw_name = file_storage.filename.strip()
    ext = raw_name.rsplit(".", 1)[-1].lower() if "." in raw_name else ""
    if ext not in allowed_exts:
        pretty = ", ".join(sorted(e.upper() for e in allowed_exts))
        return False, f"{label} must be one of: {pretty}.", None

    # Determine file size without losing stream position
    stream = file_storage.stream
    pos = stream.tell()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(pos)

    if size <= 0:
        return False, f"{label} appears to be empty.", None
    if size > MAX_UPLOAD_BYTES:
        return False, f"{label} exceeds the 5 MB limit ({size / (1024 * 1024):.1f} MB uploaded).", None

    magic = detect_magic_type(file_storage)
    expected_magic = "jpeg" if ext in ("jpg", "jpeg") else ext
    if magic != expected_magic:
        return False, f"{label} file content does not match its .{ext} extension.", None

    return True, None, ext


def save_validated_file(file_storage, directory: str, ext: str, prefix: str = "") -> tuple[str, str]:
    """Save an already-validated file with a random UUID filename.

    Returns (stored_filename, safe_original_name).
    """
    os.makedirs(directory, exist_ok=True)
    stored_name = f"{prefix}{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(directory, stored_name))
    original_name = secure_filename(file_storage.filename or stored_name) or stored_name
    return stored_name, original_name[:200]


def validate_adoption_application(form, files) -> tuple[dict, dict, dict]:
    """Validate all 7 sections of the improved adoption application.

    Returns (cleaned_data, field_errors, validated_files_meta).
    `validated_files_meta` maps doc_key -> (FileStorage, ext).
    """
    errors: dict[str, str] = {}
    data: dict = {}

    if form.get("privacy_consent") != "1":
        errors["privacy_consent"] = "You must review and accept the privacy consent notice."

    # ── Section 1: Applicant Information ──────────────────────────────────────
    app_type = clean_text(form.get("app_type"), 20)
    if app_type not in ("Individual", "Institution"):
        errors["app_type"] = "Select a valid applicant type."
    data["app_type"] = app_type

    if app_type == "Individual":
        full_name = clean_text(form.get("full_name"), 120)
        sex = clean_text(form.get("sex"), 30)
        dob_str = clean_text(form.get("dob"), 20)
        civil_status = clean_text(form.get("civil_status"), 30)

        if len(full_name) < 2:
            errors["full_name"] = "Full name must be at least 2 characters."
        if sex not in SEX_OPTIONS:
            errors["sex"] = "Please select your sex."
        if civil_status not in CIVIL_STATUS_OPTIONS:
            errors["civil_status"] = "Please select your civil status."

        if not dob_str:
            errors["dob"] = "Date of birth is required."
        else:
            try:
                dob = datetime.strptime(dob_str, "%Y-%m-%d").date()
                today = date.today()
                age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
                if dob > today:
                    errors["dob"] = "Date of birth cannot be in the future."
                elif age < 18:
                    errors["dob"] = "Applicants must be at least 18 years old."
                elif age > 120:
                    errors["dob"] = "Please enter a valid date of birth."
            except ValueError:
                errors["dob"] = "Enter a valid date in YYYY-MM-DD format."

        data.update(
            full_name=full_name,
            sex=sex,
            dob=dob_str,
            civil_status=civil_status,
        )
    else:
        inst_name = clean_text(form.get("institution_name"), 160)
        rep_name = clean_text(form.get("representative_name"), 120)
        if len(inst_name) < 2:
            errors["institution_name"] = "Institution or group name is required (min 2 chars)."
        if len(rep_name) < 2:
            errors["representative_name"] = "Representative full name is required (min 2 chars)."
        data.update(institution_name=inst_name, representative_name=rep_name)

    # Valid Government ID Photo (NEW required image!)
    valid_id_file = files.get("valid_id_image")
    ok, err, ext = validate_uploaded_file(
        valid_id_file, ALLOWED_IMAGE_EXTS, "Valid Government ID photo", required=True
    )
    validated_files: dict[str, tuple] = {}
    if not ok:
        errors["valid_id_image"] = err
    elif ext:
        validated_files["valid_id_image"] = (valid_id_file, ext)

    # ── Section 2: Address, Living Space & Contact ────────────────────────────
    address = clean_text(form.get("address"), 500)
    home_type = clean_text(form.get("home_type"), 40)
    residence_status = clean_text(form.get("residence_status"), 30)
    phone = normalize_phone(form.get("phone"))
    emergency_name = clean_text(form.get("emergency_contact_name"), 100)
    emergency_phone = normalize_phone(form.get("emergency_contact_phone"))

    if len(address) < 10:
        errors["address"] = "Enter a complete address (at least 10 characters)."
    if home_type and home_type not in HOME_TYPE_OPTIONS:
        errors["home_type"] = "Select a valid home type."
    elif not home_type:
        errors["home_type"] = "Select your home / living type."
    if residence_status not in RESIDENCE_OPTIONS:
        errors["residence_status"] = "Select your residence status."
    if not PH_PHONE_RE.match(phone):
        errors["phone"] = "Enter a valid PH mobile number (e.g., 09171234567 or +639171234567)."
    if len(emergency_name) < 2:
        errors["emergency_contact_name"] = "Provide an emergency contact name."
    if not PH_PHONE_RE.match(emergency_phone):
        errors["emergency_contact_phone"] = "Enter a valid PH mobile number for your emergency contact."
    elif emergency_phone == phone:
        errors["emergency_contact_phone"] = "Emergency contact number should differ from your own."

    data.update(
        address=address,
        home_type=home_type,
        residence_status=residence_status,
        phone=phone,
        emergency_contact_name=emergency_name,
        emergency_contact_phone=emergency_phone,
    )

    # Home / Living Environment Photo (NEW required image!)
    home_photo_file = files.get("home_photo")
    ok, err, ext = validate_uploaded_file(
        home_photo_file, ALLOWED_IMAGE_EXTS, "Home / living space photo", required=True
    )
    if not ok:
        errors["home_photo"] = err
    elif ext:
        validated_files["home_photo"] = (home_photo_file, ext)

    # Landlord Permission Proof (NEW conditionally required when Rented/Leased!)
    needs_landlord = residence_status in ("Rented", "Leased")
    landlord_file = files.get("landlord_permission_image")
    ok, err, ext = validate_uploaded_file(
        landlord_file,
        ALLOWED_DOC_EXTS,
        "Landlord / HOA pet-permission proof",
        required=needs_landlord,
    )
    if not ok:
        errors["landlord_permission_image"] = err
    elif ext:
        validated_files["landlord_permission_image"] = (landlord_file, ext)

    # ── Section 3: Financial Background ───────────────────────────────────────
    income = clean_text(form.get("income"), 40)
    income_source = clean_text(form.get("income_source"), 120)
    if income not in INCOME_OPTIONS:
        errors["income"] = "Select your average monthly income bracket."
    if len(income_source) < 2:
        errors["income_source"] = "Enter your source of income."

    data.update(income=income, income_source=income_source)

    income_file = files.get("income_proof")
    ok, err, ext = validate_uploaded_file(
        income_file, ALLOWED_DOC_EXTS, "Proof of income", required=True
    )
    if not ok:
        errors["income_proof"] = err
    elif ext:
        validated_files["income_proof"] = (income_file, ext)

    # ── Section 4: Pet History & Care Plan ────────────────────────────────────
    owned_before = clean_text(form.get("owned_before"), 10)
    sick_policy = clean_text(form.get("sick_policy"), 60)
    daily_alone_hours = clean_text(form.get("daily_alone_hours"), 20)
    if owned_before not in ("Yes", "No"):
        errors["owned_before"] = "Indicate whether you have owned a pet before."
    if sick_policy not in SICK_POLICY_OPTIONS:
        errors["sick_policy"] = "Select what you do when a pet gets sick."
    if daily_alone_hours and daily_alone_hours not in ("0–2 hrs", "3–5 hrs", "6–8 hrs", "8+ hrs"):
        errors["daily_alone_hours"] = "Select a valid range."

    data.update(
        owned_before=owned_before,
        sick_policy=sick_policy,
        daily_alone_hours=daily_alone_hours or "3–5 hrs",
    )

    # ── Section 5: Current Pets Status ────────────────────────────────────────
    has_current_pets = clean_text(form.get("has_current_pets"), 10)
    current_pet_info = clean_text(form.get("current_pet_info"), 1000)
    if has_current_pets not in ("Yes", "No"):
        errors["has_current_pets"] = "Indicate whether you currently own pets."
    if has_current_pets == "Yes" and len(current_pet_info) < 5:
        errors["current_pet_info"] = "List your current pets and their vaccination status (min 5 chars)."

    data["has_current_pets"] = has_current_pets
    if has_current_pets == "Yes":
        data["current_pet_info"] = current_pet_info
        cur_pets_file = files.get("current_pets_photo")
        ok, err, ext = validate_uploaded_file(
            cur_pets_file,
            ALLOWED_DOC_EXTS,
            "Current pets photo / vaccination card",
            required=False,
        )
        if not ok:
            errors["current_pets_photo"] = err
        elif ext:
            validated_files["current_pets_photo"] = (cur_pets_file, ext)

    # ── Section 6: Veterinary Information ─────────────────────────────────────
    has_vet = clean_text(form.get("has_vet"), 10)
    vet_clinic = clean_text(form.get("vet_clinic"), 160)
    if has_vet not in ("Yes", "No"):
        errors["has_vet"] = "Indicate whether you currently have a veterinarian."
    if has_vet == "Yes" and len(vet_clinic) < 2:
        errors["vet_clinic"] = "Enter your veterinary clinic name."

    data["has_vet"] = has_vet
    if has_vet == "Yes":
        data["vet_clinic"] = vet_clinic

    # ── Section 7: Final Commitment & Statement ───────────────────────────────
    why_adopt = clean_text(form.get("why_adopt"), 2000)
    home_visit_agreed = form.get("home_visit_agreed") == "1"
    if len(why_adopt) < 20:
        errors["why_adopt"] = "Please write at least 20 characters explaining why you want to adopt."
    if not home_visit_agreed:
        errors["home_visit_agreed"] = "Please confirm you agree to responsible care and follow-up visits."

    data["why_adopt"] = why_adopt
    data["home_visit_agreed"] = home_visit_agreed

    return data, errors, validated_files


def validate_pet_form(form) -> tuple[dict, dict]:
    """Validate add/edit pet form fields."""
    errors: dict[str, str] = {}
    name = clean_text(form.get("name"), 100)
    species = clean_text(form.get("species"), 20)
    breed = clean_text(form.get("breed"), 100)
    sex = clean_text(form.get("sex"), 20)
    size = clean_text(form.get("size"), 20)
    color = clean_text(form.get("color"), 100)
    temperament = clean_text(form.get("temperament"), 400)
    medical_notes = clean_text(form.get("medical_notes"), 1500)
    description = clean_text(form.get("description"), 2500)
    status = clean_text(form.get("status") or "Available", 20)

    try:
        age_months = int(form.get("age_months", 0))
    except (ValueError, TypeError):
        age_months = -1

    if len(name) < 2:
        errors["name"] = "Pet name must be at least 2 characters."
    if species not in ("Dog", "Cat", "Other"):
        errors["species"] = "Select a valid species."
    if age_months < 0 or age_months > 300:
        errors["age_months"] = "Age must be between 0 and 300 months."
    if sex not in ("Male", "Female", "Unknown"):
        errors["sex"] = "Select a valid sex."
    if size not in ("Small", "Medium", "Large"):
        errors["size"] = "Select a valid size."
    if status not in ("Available", "Pending", "Adopted", "Removed"):
        errors["status"] = "Select a valid status."

    data = {
        "name": name,
        "species": species,
        "breed": breed,
        "age_months": max(0, age_months),
        "sex": sex,
        "size": size,
        "color": color,
        "temperament": temperament,
        "medical_notes": medical_notes,
        "description": description,
        "status": status,
        "is_vaccinated": form.get("is_vaccinated") == "1",
        "is_neutered": form.get("is_neutered") == "1",
    }
    return data, errors


def validate_shelter_verification(
    form, files, existing_docs: dict | None = None
) -> tuple[dict, dict, dict]:
    """Validate the multi-step Shelter Verification dossier (similar to Adopter wizard).

    Allows shelters resubmitting after INFO_REQUESTED to keep already-uploaded
    documents without forcing re-upload.
    Returns (cleaned_data, field_errors, validated_files_meta).
    """
    existing_docs = existing_docs or {}
    errors: dict[str, str] = {}
    data: dict = {}
    validated_files: dict[str, tuple] = {}

    if form.get("verification_consent") != "1":
        errors["verification_consent"] = "You must certify that all submitted details and documents are genuine."

    # ── Step 1: Organization Details & Representative Contact ─────────────────
    shelter_name = clean_text(form.get("shelter_name"), 150)
    org_type = clean_text(form.get("org_type"), 60)
    registration_no = clean_text(form.get("registration_no"), 80)
    year_est_raw = clean_text(form.get("year_established"), 10)
    rep_name = clean_text(form.get("rep_name"), 120)
    rep_position = clean_text(form.get("rep_position"), 80)
    contact_email = clean_text(form.get("contact_email"), 150).lower()
    phone = normalize_phone(form.get("phone"))

    if len(shelter_name) < 2:
        errors["shelter_name"] = "Shelter name must be at least 2 characters."
    if org_type not in ORG_TYPE_OPTIONS:
        errors["org_type"] = "Select a valid organization type."
    if len(registration_no) < 3:
        errors["registration_no"] = "Enter your SEC, DTI, LGU, or barangay registration/permit number."
    try:
        year_est = int(year_est_raw)
        if year_est < 1900 or year_est > date.today().year:
            errors["year_established"] = f"Enter a year between 1900 and {date.today().year}."
    except ValueError:
        year_est = 0
        errors["year_established"] = "Enter a valid 4-digit year."
    if len(rep_name) < 2:
        errors["rep_name"] = "Representative full name is required."
    if len(rep_position) < 2:
        errors["rep_position"] = "Representative role / position is required."
    em_ok, em_err = validate_email_domain(contact_email)
    if not em_ok:
        errors["contact_email"] = em_err
    if not PH_PHONE_RE.match(phone):
        errors["phone"] = "Enter a valid PH mobile number (e.g., 09171234567)."

    data.update(
        shelter_name=shelter_name,
        org_type=org_type,
        registration_no=registration_no,
        year_established=year_est,
        rep_name=rep_name,
        rep_position=rep_position,
        contact_email=contact_email,
        phone=phone,
    )

    # ── Step 2: Location & Facility Operations ────────────────────────────────
    address = clean_text(form.get("address"), 500)
    city = clean_text(form.get("city"), 100)
    operating_hours = clean_text(form.get("operating_hours"), 120)
    capacity_raw = clean_text(form.get("capacity"), 10)
    website = clean_text(form.get("website"), 255)

    if len(address) < 10:
        errors["address"] = "Enter the full shelter address (at least 10 characters)."
    if len(city) < 2:
        errors["city"] = "Enter the city or municipality."
    if len(operating_hours) < 3:
        errors["operating_hours"] = "Provide typical operating days/hours."
    try:
        capacity = int(capacity_raw)
        if capacity < 1 or capacity > 5000:
            errors["capacity"] = "Capacity must be between 1 and 5,000 animals."
    except ValueError:
        capacity = 0
        errors["capacity"] = "Enter a valid number."
    if website and not website.startswith(("http://", "https://")):
        errors["website"] = "Website URL must start with http:// or https://."

    data.update(
        address=address,
        city=city,
        operating_hours=operating_hours,
        capacity=capacity,
        website=website,
    )

    # ── Step 3: Animal Welfare & Adoption Policies ────────────────────────────
    screening_policy = clean_text(form.get("screening_policy"), 1000)
    medical_standard = clean_text(form.get("medical_standard"), 1000)
    emergency_partner = clean_text(form.get("emergency_partner"), 160)
    mission = clean_text(form.get("mission"), 1500)

    if len(screening_policy) < 15:
        errors["screening_policy"] = "Describe how you screen adopters (at least 15 characters)."
    if len(medical_standard) < 10:
        errors["medical_standard"] = "Describe vaccination / health care standards (at least 10 characters)."
    if len(emergency_partner) < 2:
        errors["emergency_partner"] = "Enter your partner animal clinic or licensed vet contact."
    if len(mission) < 20:
        errors["mission"] = "Write at least 20 characters about your shelter's mission."

    data.update(
        screening_policy=screening_policy,
        medical_standard=medical_standard,
        emergency_partner=emergency_partner,
        mission=mission,
    )

    # ── Step 4: Verification Documents (Required unless previously uploaded) ──
    doc_specs = [
        ("rep_id_image", ALLOWED_IMAGE_EXTS, "Representative Valid ID photo", True),
        ("facility_photo", ALLOWED_IMAGE_EXTS, "Shelter premises photo", True),
        ("registration_doc", ALLOWED_DOC_EXTS, "Permit / registration document", True),
        ("vet_endorsement_doc", ALLOWED_DOC_EXTS, "Partner clinic endorsement (optional)", False),
    ]
    for key, exts, label, req in doc_specs:
        f_obj = files.get(key)
        has_new = bool(f_obj and getattr(f_obj, "filename", "").strip())
        must_provide = req and (key not in existing_docs)
        if has_new or must_provide:
            ok, err, ext = validate_uploaded_file(f_obj, exts, label, required=must_provide)
            if not ok:
                errors[key] = err
            elif ext:
                validated_files[key] = (f_obj, ext)

    # ── Step 5: Pledge ────────────────────────────────────────────────────────
    data["welfare_pledge"] = form.get("welfare_pledge") == "1"
    if not data["welfare_pledge"]:
        errors["welfare_pledge"] = "Please agree to uphold responsible animal welfare standards."

    return data, errors, validated_files
