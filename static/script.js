/* ============================================================================
   PawAdopt Flask — Client Interactions
   - Landing page non-scrollable tab switcher + integrated Auth controls
   - Fixed navbar dropdown, mobile menu, and dark-mode toggle
   - Enhanced 7-step adoption wizard with live validation & image previews
   - Favorite toggles, confirm modals, upload drop zones, toast dismissal
   ============================================================================ */

document.addEventListener('DOMContentLoaded', () => {
    const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';

    // ─── Toasts ────────────────────────────────────────────────────────────
    document.querySelectorAll('.toast').forEach((toast) => {
        const closeBtn = toast.querySelector('.toast-close');
        const remove = () => toast.remove();
        closeBtn?.addEventListener('click', remove);
        setTimeout(remove, 5000);
    });

    // ─── App Navbar (dropdown, mobile drawer, quick theme toggle) ──────────
    const navToggle = document.getElementById('navToggle');
    const appNavLinks = document.getElementById('appNavLinks');
    navToggle?.addEventListener('click', () => {
        const open = appNavLinks.classList.toggle('open');
        navToggle.setAttribute('aria-expanded', String(open));
    });

    const userDropdown = document.getElementById('userDropdown');
    if (userDropdown) {
        userDropdown.querySelector('.user-pill')?.addEventListener('click', (e) => {
            e.stopPropagation();
            userDropdown.classList.toggle('open');
        });
        document.addEventListener('click', () => userDropdown.classList.remove('open'));
    }

    const themeToggle = document.getElementById('themeQuickToggle');
    themeToggle?.addEventListener('click', async () => {
        const html = document.documentElement;
        const next = html.dataset.theme === 'dark' ? 'light' : 'dark';
        html.dataset.theme = next;
        const icon = themeToggle.querySelector('i');
        if (icon) icon.className = next === 'dark' ? 'fa-solid fa-sun' : 'fa-solid fa-moon';
        try {
            await fetch('/api/preferences/theme', {
                method: 'POST',
                headers: { 'X-CSRF-Token': csrfToken, 'X-Requested-With': 'fetch' },
            });
        } catch (_err) { /* non-blocking */ }
    });

    // ─── Custom Confirm Modal (replaces browser confirm()) ─────────────────
    const confirmModal = document.getElementById('confirmModal');
    const confirmMsg = document.getElementById('confirmModalMessage');
    const confirmOk = document.getElementById('confirmOkBtn');
    const confirmCancel = document.getElementById('confirmCancelBtn');
    let pendingForm = null;

    document.querySelectorAll('form[data-confirm]').forEach((form) => {
        form.addEventListener('submit', (e) => {
            if (form.dataset.confirmed === '1') return;
            e.preventDefault();
            pendingForm = form;
            if (confirmMsg) confirmMsg.textContent = form.dataset.confirm || 'Are you sure?';
            if (confirmModal) confirmModal.hidden = false;
        });
    });

    confirmCancel?.addEventListener('click', () => {
        pendingForm = null;
        if (confirmModal) confirmModal.hidden = true;
    });
    confirmOk?.addEventListener('click', () => {
        if (pendingForm) {
            pendingForm.dataset.confirmed = '1';
            pendingForm.submit();
        }
        if (confirmModal) confirmModal.hidden = true;
    });

    // ─── Generic Info Modals ───────────────────────────────────────────────
    document.querySelectorAll('[data-open-modal]').forEach((trigger) => {
        trigger.addEventListener('click', (e) => {
            e.preventDefault();
            const target = document.getElementById(trigger.dataset.openModal);
            if (target) target.hidden = false;
        });
    });
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const modal = btn.closest('.modal-backdrop');
            if (modal) modal.hidden = true;
        });
    });
    document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
        backdrop.addEventListener('click', (e) => {
            if (e.target === backdrop && backdrop.id !== 'adoptModal') {
                backdrop.hidden = true;
            }
        });
    });

    // ─── Landing Page Tabbed Stage (no full-page scroll) ───────────────────
    const tabs = document.querySelectorAll('.landing-tab[data-tab-target]');
    const panels = document.querySelectorAll('.stage-panel');

    function activateLandingTab(tabName) {
        if (!document.getElementById(`panel-${tabName}`)) tabName = 'home';
        tabs.forEach((t) => {
            const active = t.dataset.tabTarget === tabName;
            t.classList.toggle('active', active);
            t.setAttribute('aria-selected', String(active));
        });
        panels.forEach((p) => p.classList.toggle('active', p.id === `panel-${tabName}`));
        if (history.replaceState) history.replaceState(null, '', `#${tabName}`);
    }

    tabs.forEach((tab) => {
        tab.addEventListener('click', () => activateLandingTab(tab.dataset.tabTarget));
    });

    document.querySelectorAll('[data-tab-jump]').forEach((el) => {
        el.addEventListener('click', (e) => {
            if (el.tagName === 'A') e.preventDefault();
            activateLandingTab(el.dataset.tabJump);
            if (el.dataset.authSwitch) setAuthMode(el.dataset.authSwitch);
            if (el.dataset.registerRole) setRegisterRole(el.dataset.registerRole);
        });
    });

    // Honor URL hash on load (e.g., /#auth, /#pets)
    if (tabs.length && window.location.hash) {
        const hashTab = window.location.hash.replace('#', '');
        if (document.getElementById(`panel-${hashTab}`)) activateLandingTab(hashTab);
    }

    // About sub-tabs
    document.querySelectorAll('.subtab[data-subtab]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const name = btn.dataset.subtab;
            document.querySelectorAll('.subtab').forEach((b) => b.classList.toggle('active', b === btn));
            document.querySelectorAll('.subtab-panel').forEach((p) => p.classList.toggle('active', p.id === `subtab-${name}`));
        });
    });

    // ─── Integrated Auth Controls ──────────────────────────────────────────
    function setAuthMode(mode) {
        document.querySelectorAll('[data-auth-mode-btn]').forEach((b) => {
            b.classList.toggle('active', b.dataset.authModeBtn === mode);
        });
        document.getElementById('loginForm')?.classList.toggle('active', mode === 'login');
        document.getElementById('registerForm')?.classList.toggle('active', mode === 'register');
    }

    function setRegisterRole(role) {
        const input = document.getElementById('registerRoleInput');
        if (input) input.value = role;
        document.querySelectorAll('#registerRoleToggle .role-btn').forEach((b) => {
            b.classList.toggle('active', b.dataset.role === role);
        });
        const label = document.getElementById('regNameLabel');
        const hint = document.getElementById('vetPendingHint');
        if (label) label.textContent = role === 'VETERINARY' ? 'Shelter Name' : 'Full Name';
        if (hint) hint.hidden = role !== 'VETERINARY';
    }

    document.querySelectorAll('[data-auth-mode-btn]').forEach((btn) => {
        btn.addEventListener('click', () => setAuthMode(btn.dataset.authModeBtn));
    });

    document.querySelectorAll('#loginRoleToggle .role-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('#loginRoleToggle .role-btn').forEach((b) => b.classList.toggle('active', b === btn));
            const input = document.getElementById('loginRoleInput');
            if (input) input.value = btn.dataset.role;
        });
    });

    document.querySelectorAll('#registerRoleToggle .role-btn').forEach((btn) => {
        btn.addEventListener('click', () => setRegisterRole(btn.dataset.role));
    });

    // Live Email Domain Validation on Register Form
    const regForm = document.getElementById('registerForm');
    const regEmailInput = document.getElementById('regEmail');
    const regEmailError = document.getElementById('regEmailError');
    const allowedDomains = (regForm?.dataset.allowedDomains || '')
        .split(',')
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);

    const checkEmailDomain = () => {
        if (!regEmailInput || !regEmailError || !allowedDomains.length) return true;
        const val = regEmailInput.value.trim().toLowerCase();
        if (!val || !val.includes('@')) {
            regEmailError.textContent = '';
            regEmailInput.removeAttribute('aria-invalid');
            return true;
        }
        const domain = val.split('@').pop();
        if (!allowedDomains.includes(domain)) {
            regEmailError.textContent = `Domain '@${domain}' is not allowed. Use a valid provider like @gmail.com, @yahoo.com, @outlook.com, @proton.me, @icloud.com, or @pawadopt.com.`;
            regEmailInput.setAttribute('aria-invalid', 'true');
            return false;
        }
        regEmailError.textContent = '';
        regEmailInput.removeAttribute('aria-invalid');
        return true;
    };

    regEmailInput?.addEventListener('blur', checkEmailDomain);
    regEmailInput?.addEventListener('input', () => {
        if (regEmailInput.getAttribute('aria-invalid') === 'true') checkEmailDomain();
    });
    regForm?.addEventListener('submit', (e) => {
        if (!checkEmailDomain()) {
            e.preventDefault();
            regEmailInput?.focus();
        }
    });

    // Password eye toggles
    document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const input = document.getElementById(btn.dataset.togglePw);
            if (!input) return;
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            const icon = btn.querySelector('i');
            if (icon) icon.className = show ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
        });
    });

    // Password strength meter
    const regPw = document.getElementById('regPassword');
    const barSpan = document.querySelector('#pwStrengthBar span');
    regPw?.addEventListener('input', () => {
        if (!barSpan) return;
        const v = regPw.value;
        let score = 0;
        if (v.length >= 8) score++;
        if (/[A-Z]/.test(v)) score++;
        if (/[0-9]/.test(v)) score++;
        if (/[^A-Za-z0-9]/.test(v)) score++;
        const widths = ['0%', '25%', '50%', '75%', '100%'];
        const colors = ['transparent', '#dc2626', '#d97706', '#0ea5e9', '#16a34a'];
        barSpan.style.width = widths[score];
        barSpan.style.background = colors[score];
    });

    // ─── Gallery Thumbnails & Favorites Toggle ─────────────────────────────
    const galleryMain = document.getElementById('galleryMain');
    document.querySelectorAll('[data-gallery-thumb]').forEach((thumb) => {
        thumb.addEventListener('click', () => {
            if (galleryMain) galleryMain.src = thumb.dataset.galleryThumb;
            document.querySelectorAll('[data-gallery-thumb]').forEach((t) => t.classList.remove('active'));
            thumb.classList.add('active');
        });
    });

    document.querySelectorAll('[data-fav-toggle]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const petId = btn.dataset.favToggle;
            try {
                const res = await fetch('/api/favorites/toggle', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': csrfToken,
                        'X-Requested-With': 'fetch',
                    },
                    body: JSON.stringify({ pet_id: Number(petId) }),
                });
                const data = await res.json();
                if (!data.success) return;
                btn.classList.toggle('active', data.favorited);
                const icon = btn.querySelector('i');
                if (icon) icon.className = data.favorited ? 'fa-solid fa-heart' : 'fa-regular fa-heart';
                if (btn.classList.contains('fav-btn')) {
                    btn.innerHTML = `<i class="fa-${data.favorited ? 'solid' : 'regular'} fa-heart"></i> ${data.favorited ? 'Saved' : 'Save'}`;
                }
            } catch (_err) { /* silent */ }
        });
    });

    // ─── Drag & Drop Upload Zones with Instant Image Previews ──────────────
    document.querySelectorAll('[data-upload-zone]').forEach((zone) => {
        const input = zone.querySelector('input[type="file"]');
        const preview = zone.querySelector('.upload-preview');
        const prompt = zone.querySelector('.upload-zone__prompt');

        const renderPreviews = () => {
            if (!preview || !input) return;
            const files = Array.from(input.files || []);
            preview.innerHTML = '';
            if (!files.length) {
                preview.hidden = true;
                if (prompt) prompt.hidden = false;
                return;
            }
            preview.hidden = false;
            if (prompt) prompt.hidden = true;
            files.forEach((file) => {
                const chip = document.createElement('div');
                chip.className = 'preview-chip';
                if (file.type.startsWith('image/')) {
                    const img = document.createElement('img');
                    img.src = URL.createObjectURL(file);
                    img.onload = () => URL.revokeObjectURL(img.src);
                    chip.appendChild(img);
                } else {
                    const icon = document.createElement('i');
                    icon.className = 'fa-solid fa-file-pdf text-danger';
                    chip.appendChild(icon);
                }
                const info = document.createElement('span');
                const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
                info.textContent = `${file.name} (${sizeMb} MB)`;
                chip.appendChild(info);
                preview.appendChild(chip);
            });
        };

        input?.addEventListener('change', renderPreviews);
        zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('dragover'); });
        zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
        zone.addEventListener('drop', () => zone.classList.remove('dragover'));
    });

    // ─── Character Counters ────────────────────────────────────────────────
    document.querySelectorAll('[data-counter]').forEach((el) => {
        const counter = document.getElementById(el.dataset.counter);
        if (!counter) return;
        const max = el.getAttribute('maxlength') || '';
        const update = () => { counter.textContent = `${el.value.length}${max ? ' / ' + max : ''}`; };
        el.addEventListener('input', update);
        update();
    });

    // ─── Enhanced 7-Step Adoption Wizard ───────────────────────────────────
    const adoptModal = document.getElementById('adoptModal');
    const wizardForm = document.getElementById('adoptionWizardForm');
    if (adoptModal && wizardForm) {
        const totalSteps = 7;
        let currentStep = 1;
        const titles = [
            'Step 1 of 7 — Applicant Info & Valid ID Photo',
            'Step 2 of 7 — Address, Residence & Home Photo',
            'Step 3 of 7 — Financial Background & Proof of Income',
            'Step 4 of 7 — Pet History & Daily Care Plan',
            'Step 5 of 7 — Current Pets & Optional Health Photo',
            'Step 6 of 7 — Veterinary Information',
            'Step 7 of 7 — Final Statement & Document Review',
        ];
        const petId = wizardForm.dataset.petId;
        const draftKey = `pawadopt_draft_${petId}`;
        const prevBtn = document.getElementById('wizardPrevBtn');
        const nextBtn = document.getElementById('wizardNextBtn');
        const errBanner = document.getElementById('wizardErrorBanner');
        const consentGate = document.getElementById('privacyConsentGate');
        const consentCheck = document.getElementById('privacyConsentCheck');
        const consentHidden = document.getElementById('privacyConsentHidden');

        document.getElementById('openAdoptModalBtn')?.addEventListener('click', () => {
            adoptModal.hidden = false;
            consentGate.hidden = false;
            restoreDraft();
        });
        document.querySelectorAll('[data-close-adopt]').forEach((btn) => {
            btn.addEventListener('click', () => { adoptModal.hidden = true; });
        });
        document.getElementById('acceptConsentBtn')?.addEventListener('click', () => {
            if (!consentCheck?.checked) {
                document.getElementById('privacyConsentError').hidden = false;
                return;
            }
            consentHidden.value = '1';
            consentGate.hidden = true;
            document.getElementById('privacyConsentError').hidden = true;
            renderStep();
        });

        // Conditional field toggling
        const appType = document.getElementById('appType');
        const syncAppType = () => {
            const isInst = appType?.value === 'Institution';
            document.getElementById('individualFields').hidden = isInst;
            document.getElementById('institutionFields').hidden = !isInst;
            document.querySelectorAll('#individualFields input, #individualFields select').forEach((f) => {
                f.disabled = isInst; f.required = !isInst;
            });
            document.querySelectorAll('#institutionFields input').forEach((f) => {
                f.disabled = !isInst; f.required = isInst;
            });
        };
        appType?.addEventListener('change', syncAppType);
        syncAppType();

        const resStatus = document.getElementById('residenceStatus');
        const syncLandlord = () => {
            const needed = ['Rented', 'Leased'].includes(resStatus?.value || '');
            const wrap = document.getElementById('landlordProofWrap');
            const input = document.getElementById('landlordProof');
            if (wrap) wrap.hidden = !needed;
            if (input) { input.disabled = !needed; input.required = needed; }
        };
        resStatus?.addEventListener('change', syncLandlord);
        syncLandlord();

        const hasPets = document.getElementById('hasCurrentPets');
        const syncCurPets = () => {
            const yes = hasPets?.value === 'Yes';
            document.getElementById('currentPetsDetails').hidden = !yes;
            const info = document.getElementById('currentPetInfo');
            const photo = document.getElementById('currentPetsPhoto');
            if (info) { info.disabled = !yes; info.required = yes; }
            if (photo) photo.disabled = !yes;
        };
        hasPets?.addEventListener('change', syncCurPets);
        syncCurPets();

        const hasVet = document.getElementById('hasVetSelect');
        const syncVet = () => {
            const yes = hasVet?.value === 'Yes';
            document.getElementById('vetClinicWrap').hidden = !yes;
            const clinic = document.getElementById('vetClinicInput');
            if (clinic) { clinic.disabled = !yes; clinic.required = yes; }
        };
        hasVet?.addEventListener('change', syncVet);
        syncVet();

        // Draft auto-save (text fields only; browsers forbid storing File inputs)
        const saveDraft = () => {
            const obj = {};
            wizardForm.querySelectorAll('input, select, textarea').forEach((el) => {
                if (['hidden', 'file'].includes(el.type) || !el.name) return;
                if (el.type === 'radio') { if (el.checked) obj[el.name] = el.value; }
                else if (el.type === 'checkbox') obj[el.name] = el.checked ? '1' : '';
                else obj[el.name] = el.value;
            });
            try { sessionStorage.setItem(draftKey, JSON.stringify(obj)); } catch (_e) {}
        };
        const restoreDraft = () => {
            try {
                const raw = sessionStorage.getItem(draftKey);
                if (!raw) return;
                const obj = JSON.parse(raw);
                Object.entries(obj).forEach(([k, v]) => {
                    const el = wizardForm.elements[k];
                    if (!el) return;
                    if (el instanceof RadioNodeList) {
                        el.forEach((r) => { r.checked = r.value === v; });
                    } else if (el.type === 'checkbox') {
                        el.checked = v === '1';
                    } else if (el.type !== 'file') {
                        el.value = v;
                    }
                });
                syncAppType(); syncLandlord(); syncCurPets(); syncVet();
            } catch (_e) {}
        };
        wizardForm.addEventListener('input', saveDraft);
        wizardForm.addEventListener('change', saveDraft);

        function clearFieldErrors(scope = wizardForm) {
            scope.querySelectorAll('.field-error').forEach((el) => { el.textContent = ''; });
            scope.querySelectorAll('[aria-invalid="true"]').forEach((el) => el.removeAttribute('aria-invalid'));
            if (errBanner) { errBanner.hidden = true; errBanner.textContent = ''; }
        }

        function setFieldError(name, msg) {
            const errEl = wizardForm.querySelector(`[data-err-for="${name}"]`);
            if (errEl) errEl.textContent = msg;
            const field = wizardForm.querySelector(`[name="${name}"]`);
            if (field) field.setAttribute('aria-invalid', 'true');
        }

        function validateStep(stepNum) {
            const step = wizardForm.querySelector(`.wizard-step[data-step="${stepNum}"]`);
            if (!step) return true;
            clearFieldErrors(step);
            const issues = [];
            const fields = Array.from(step.querySelectorAll('input, select, textarea')).filter(
                (f) => !f.disabled && f.type !== 'hidden'
            );

            for (const f of fields) {
                if (f.type === 'file') {
                    const file = f.files?.[0];
                    if (f.required && !file) {
                        const msg = 'Please attach the required file.';
                        setFieldError(f.name, msg); issues.push(msg);
                    } else if (file) {
                        const maxBytes = 5 * 1024 * 1024;
                        const isImgOnly = f.accept.includes('image/') && !f.accept.includes('pdf');
                        const re = isImgOnly ? /\.(jpe?g|png|webp)$/i : /\.(pdf|jpe?g|png|webp)$/i;
                        if (!re.test(file.name)) {
                            const msg = isImgOnly ? 'Upload a JPG, PNG, or WEBP image.' : 'Upload a PDF, JPG, PNG, or WEBP file.';
                            setFieldError(f.name, msg); issues.push(msg);
                        } else if (file.size > maxBytes) {
                            const msg = 'File exceeds 5 MB limit.';
                            setFieldError(f.name, msg); issues.push(msg);
                        }
                    }
                    continue;
                }
                if (f.type === 'radio') {
                    const checked = step.querySelector(`input[name="${f.name}"]:checked`);
                    if (f.required && !checked && !issues.some((x) => x.includes(f.name))) {
                        setFieldError(f.name, 'Please select an option.');
                        issues.push(`Select ${f.name}`);
                    }
                    continue;
                }
                if (f.type === 'checkbox') {
                    if (f.required && !f.checked) {
                        setFieldError(f.name, 'Please confirm this agreement.');
                        issues.push('Confirm agreement');
                    }
                    continue;
                }
                const val = (f.value || '').trim();
                if (f.required && !val) {
                    const msg = 'This field is required.';
                    setFieldError(f.name, msg); issues.push(msg);
                } else if (f.name === 'phone' || f.name === 'emergency_contact_phone') {
                    const norm = val.replace(/[\s\-()]/g, '');
                    if (!/^(?:\+?63|0)9\d{9}$/.test(norm)) {
                        const msg = 'Use a valid PH mobile (e.g., 09171234567).';
                        setFieldError(f.name, msg); issues.push(msg);
                    }
                } else if (f.name === 'dob' && f.max && val > f.max) {
                    const msg = 'You must be at least 18 years old.';
                    setFieldError(f.name, msg); issues.push(msg);
                } else if (f.minLength > 0 && val.length < f.minLength) {
                    const msg = `Enter at least ${f.minLength} characters.`;
                    setFieldError(f.name, msg); issues.push(msg);
                }
            }

            if (stepNum === 2) {
                const p1 = (wizardForm.elements.phone?.value || '').replace(/[\s\-()]/g, '');
                const p2 = (wizardForm.elements.emergency_contact_phone?.value || '').replace(/[\s\-()]/g, '');
                if (p1 && p2 && p1 === p2) {
                    setFieldError('emergency_contact_phone', 'Must differ from your own mobile number.');
                    issues.push('Emergency phone');
                }
            }

            if (issues.length) {
                errBanner.textContent = `Please fix ${issues.length} highlighted item(s) in Step ${stepNum} before continuing.`;
                errBanner.hidden = false;
                step.querySelector('[aria-invalid="true"]')?.focus();
                return false;
            }
            return true;
        }

        function renderDocSummary() {
            const box = document.getElementById('wizardDocSummary');
            if (!box) return;
            const checks = [
                ['valid_id_image', 'Valid Government ID Photo', true],
                ['home_photo', 'Home / Living Space Photo', true],
                ['income_proof', 'Proof of Income', true],
                ['landlord_permission_image', 'Landlord Permission', ['Rented', 'Leased'].includes(resStatus?.value || '')],
                ['current_pets_photo', 'Current Pets Photo / Vax Card', false],
            ];
            box.innerHTML = '<strong>Document Checklist</strong><ul style="margin:6px 0 0;padding-left:18px">' +
                checks.map(([name, label, req]) => {
                    const has = Boolean(wizardForm.elements[name]?.files?.length);
                    const icon = has ? '✅' : (req ? '⚠️' : '⚪');
                    const state = has ? wizardForm.elements[name].files[0].name : (req ? 'Missing (required)' : 'Optional');
                    return `<li>${icon} <strong>${label}:</strong> ${state}</li>`;
                }).join('') + '</ul>';
        }

        function renderStep() {
            wizardForm.querySelectorAll('.wizard-step').forEach((s) => {
                s.classList.toggle('active', Number(s.dataset.step) === currentStep);
            });
            document.getElementById('wizardStepSubtitle').textContent = titles[currentStep - 1];
            document.getElementById('wizardProgressFill').style.width = `${Math.round((currentStep / totalSteps) * 100)}%`;
            document.querySelectorAll('[data-step-dot]').forEach((dot) => {
                const n = Number(dot.dataset.stepDot);
                dot.classList.toggle('active', n === currentStep);
                dot.classList.toggle('done', n < currentStep);
            });
            prevBtn.hidden = currentStep === 1;
            nextBtn.innerHTML = currentStep === totalSteps
                ? '<i class="fa-solid fa-paper-plane"></i> Submit Application'
                : 'Next Step <i class="fa-solid fa-arrow-right"></i>';
            if (currentStep === totalSteps) renderDocSummary();
        }

        prevBtn.addEventListener('click', () => {
            if (currentStep > 1) { currentStep--; renderStep(); }
        });

        nextBtn.addEventListener('click', async () => {
            if (!validateStep(currentStep)) return;
            if (currentStep < totalSteps) {
                currentStep++;
                renderStep();
                return;
            }
            // Final Submit via Fetch with FormData (includes all images/PDFs!)
            nextBtn.disabled = true;
            nextBtn.textContent = 'Submitting…';
            try {
                const res = await fetch(wizardForm.action, {
                    method: 'POST',
                    headers: { 'X-CSRF-Token': csrfToken, 'X-Requested-With': 'fetch' },
                    body: new FormData(wizardForm),
                });
                const data = await res.json();
                if (data.success) {
                    try { sessionStorage.removeItem(draftKey); } catch (_e) {}
                    window.location.href = data.redirect_url || '/adopter/applications';
                } else {
                    clearFieldErrors();
                    if (data.errors) {
                        Object.entries(data.errors).forEach(([k, v]) => setFieldError(k, v));
                        // Jump to first step containing a server-side error
                        const firstErrField = wizardForm.querySelector('[aria-invalid="true"]');
                        const errStep = firstErrField?.closest('.wizard-step')?.dataset.step;
                        if (errStep) { currentStep = Number(errStep); renderStep(); }
                    }
                    errBanner.textContent = data.message || 'Submission failed. Review the highlighted fields.';
                    errBanner.hidden = false;
                }
            } catch (_err) {
                errBanner.textContent = 'Network error while submitting. Please try again.';
                errBanner.hidden = false;
            } finally {
                nextBtn.disabled = false;
                nextBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Submit Application';
            }
        });

        document.querySelectorAll('[data-step-dot]').forEach((dot) => {
            dot.addEventListener('click', () => {
                const target = Number(dot.dataset.stepDot);
                if (target < currentStep) { currentStep = target; renderStep(); }
            });
        });
    }
});
