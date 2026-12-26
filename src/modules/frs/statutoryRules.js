/**
 * Xentra People HRMS — FRS v1.0 Singapore Onboarding & Statutory Rules Engine
 * Pure JavaScript. NO hard-coded statutory CPF/SDL/SHG rates (FRS p.1, p.5).
 * Rates are loaded from public.statutory_rate_tables (effective-dated).
 */

export const RESIDENCY_OPTIONS = [
  'Singapore Citizen',
  'Singapore PR',
  'Foreign Employee',
];

export const WORK_PASS_TYPES = ['EP', 'S Pass', 'Work Permit', 'DP', 'LTVP', 'Other'];

export const EMPLOYMENT_TYPES = ['Permanent', 'Fixed-term', 'Temporary', 'Part-time'];

export function normalizeResidency(val) {
  const s = String(val || '').trim().toLowerCase();
  if (s.includes('citizen')) return 'Singapore Citizen';
  if (s === 'pr' || /\bpr\b/.test(s) || s.includes('permanent')) return 'Singapore PR';
  if (s.includes('foreign') || s.includes('ep') || s.includes('s pass') || s.includes('work permit') || s.includes('wp')) {
    return 'Foreign Employee';
  }
  return '';
}

/**
 * Derive completed age as of a reference date (default today).
 */
export function deriveAge(dob, asOf = new Date()) {
  if (!dob) return null;
  const birth = new Date(dob);
  if (Number.isNaN(birth.getTime())) return null;
  const ref = new Date(asOf);
  let age = ref.getFullYear() - birth.getFullYear();
  const m = ref.getMonth() - birth.getMonth();
  if (m < 0 || (m === 0 && ref.getDate() < birth.getDate())) age--;
  return age;
}

/**
 * Derive Singapore PR contribution year (1, 2, or 3+) from PR effective date.
 */
export function derivePrContributionYear(prEffectiveDate, asOf = new Date()) {
  if (!prEffectiveDate) return null;
  const start = new Date(prEffectiveDate);
  if (Number.isNaN(start.getTime())) return null;
  const ref = new Date(asOf);
  if (ref < start) return 0;
  let years = ref.getFullYear() - start.getFullYear();
  const m = ref.getMonth() - start.getMonth();
  if (m < 0 || (m === 0 && ref.getDate() < start.getDate())) years--;
  return Math.min(3, years + 1); // 1 = Year 1, 2 = Year 2, 3 = Year 3+
}

/**
 * Mask NRIC/FIN: keep only prefix char + last 4 chars (e.g. S****567A).
 */
export function maskIdentityNumber(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (!s) return null;
  if (s.length <= 4) return '****';
  return `${s[0]}${'*'.repeat(Math.max(3, s.length - 5))}${s.slice(-4)}`;
}

/**
 * Mask bank account number while preserving leading zeros on stored value.
 */
export function maskBankAccount(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (s.length <= 4) return '****';
  return `${'*'.repeat(Math.min(8, s.length - 4))}${s.slice(-4)}`;
}

/**
 * Basic SG NRIC/FIN format check (S/T/F/G/M + 7 digits + checksum letter).
 */
export function isValidSgNricFin(raw) {
  return /^[STFGM]\d{7}[A-Z]$/i.test(String(raw || '').trim());
}

/**
 * Determine FR-01 decision flags strictly from residency + explicit HR levy declaration.
 * Never infers levy solely from nationality (FRS p.2).
 */
export function evaluateResidencyDecision(data = {}, asOf = new Date()) {
  const residency = normalizeResidency(data.residency_status);
  const age = deriveAge(data.date_of_birth, asOf);
  const isCitizen = residency === 'Singapore Citizen';
  const isPr = residency === 'Singapore PR';
  const isForeign = residency === 'Foreign Employee';

  const prYear = isPr ? derivePrContributionYear(data.pr_effective_date, asOf) : null;
  const passType = String(data.work_pass_type || '').trim();
  const isEp = isForeign && passType.toUpperCase() === 'EP';

  // Citizen or PR: CPF enabled, levy not applicable.
  // Foreign: CPF disabled, levy enabled ONLY if HR explicitly marks levy liable (EP generally no levy).
  const cpfEnabled = isCitizen || isPr;
  const levyLiable =
    isForeign &&
    (data.levy_liable === true || data.levy_liable === 'true' || data.levy_liable === 'Yes');
  const levyAmount = levyLiable && data.levy_amount_sgd != null && data.levy_amount_sgd !== ''
    ? Number(data.levy_amount_sgd)
    : null;

  return {
    residencyStatus: residency,
    age,
    cpfEnabled,
    prContributionYear: prYear,
    cpfArrangement: isPr ? (data.cpf_arrangement || 'FULL') : isCitizen ? 'FULL' : 'NONE',
    levyApplicable: levyLiable,
    levyAmountSgd: levyAmount,
    isEp,
    residencyClass: isCitizen
      ? 'Citizen'
      : isPr
      ? prYear === 1
        ? 'PR_Y1'
        : prYear === 2
        ? 'PR_Y2'
        : 'PR_Y3_PLUS'
      : 'FOREIGN',
  };
}

/**
 * Validate complete employee onboarding data before HR activation (FR-01 to FR-09).
 * Draft saves skip blocking; activation returns field-level errors if anything required is missing (AC-05).
 */
export function validateForActivation(data = {}) {
  const errors = [];
  const warnings = [];
  const addErr = (field, message) => errors.push({ field, message });
  const addWarn = (field, message) => warnings.push({ field, message });

  // FR-01: Residency & Identity
  const residency = normalizeResidency(data.residency_status);
  if (!residency) addErr('residency_status', 'Residency status is required (Citizen, PR, or Foreign Employee).');
  const fullName = String(data.display_name || `${data.first_name || ''} ${data.last_name || ''}`).trim();
  if (!fullName) addErr('first_name', 'Full legal name is required.');
  if (!data.date_of_birth) {
    addErr('date_of_birth', 'Date of birth is required.');
  } else if (new Date(data.date_of_birth) > new Date()) {
    addErr('date_of_birth', 'Date of birth cannot be in the future.');
  }
  if (!String(data.nationality || '').trim()) addErr('nationality', 'Nationality is required.');

  if (residency === 'Singapore Citizen' || residency === 'Singapore PR') {
    if (!String(data.identity_doc_number || '').trim()) {
      addErr('identity_doc_number', 'NRIC number is required for Citizen / PR.');
    } else if (!isValidSgNricFin(data.identity_doc_number)) {
      addWarn('identity_doc_number', 'NRIC format does not match standard S/T/F/G/M + 7 digits + letter.');
    }
    if (residency === 'Singapore PR') {
      if (!data.pr_effective_date) addErr('pr_effective_date', 'PR effective date is required to derive CPF contribution year.');
      if (!data.cpf_arrangement) addWarn('cpf_arrangement', 'PR CPF arrangement not explicitly selected; verify FULL vs GRADUATED.');
    }
  } else if (residency === 'Foreign Employee') {
    if (!String(data.identity_doc_number || '').trim() && !String(data.passport_number || '').trim()) {
      addErr('identity_doc_number', 'FIN or passport number is required for Foreign Employee.');
    }
    if (data.passport_issue_date && data.passport_expiry_date && data.passport_expiry_date <= data.passport_issue_date) {
      addErr('passport_expiry_date', 'Passport expiry date must be after issue date.');
    }
    if (!String(data.work_pass_type || '').trim()) {
      addErr('work_pass_type', 'Work pass type (EP / S Pass / Work Permit) is required.');
    }
    if (data.work_pass_issue_date && data.work_pass_expiry_date && data.work_pass_expiry_date <= data.work_pass_issue_date) {
      addErr('work_pass_expiry_date', 'Work pass expiry date must be after issue date.');
    }
    const isLevyLiable = data.levy_liable === true || data.levy_liable === 'true' || data.levy_liable === 'Yes';
    if (isLevyLiable && (data.levy_amount_sgd == null || data.levy_amount_sgd === '' || Number(data.levy_amount_sgd) < 0)) {
      addErr('levy_amount_sgd', 'Monthly levy SGD amount is required when employee is marked levy-liable.');
    }
  }

  // FR-02: Contact & Emergency
  const hasPhone = Boolean(String(data.personal_mobile_number || data.work_phone || '').trim());
  const hasEmail = Boolean(String(data.personal_email || data.work_email || '').trim());
  if (!hasPhone && !hasEmail) {
    addErr('personal_mobile_number', 'At least one contact channel (mobile or email) is required.');
  }
  if (data.work_email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(data.work_email).trim())) {
    addErr('work_email', 'Work email format is invalid.');
  }
  if (data.personal_email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(data.personal_email).trim())) {
    addErr('personal_email', 'Personal email format is invalid.');
  }
  if (!String(data.primary_contact_name || '').trim()) {
    addErr('primary_contact_name', 'Emergency contact name is required.');
  } else if (fullName && String(data.primary_contact_name).trim().toLowerCase() === fullName.toLowerCase()) {
    addErr('primary_contact_name', 'Emergency contact must be different from the employee.');
  }
  if (!String(data.primary_contact_phone || '').trim()) {
    addErr('primary_contact_phone', 'Emergency contact phone is required.');
  }

  // FR-03: Employment configuration
  if (!String(data.main_department || '').trim()) addErr('main_department', 'Department is required.');
  if (!String(data.designation || data.job_title || '').trim()) addErr('designation', 'Designation is required.');
  if (!String(data.employment_type || '').trim()) addErr('employment_type', 'Employment type is required.');
  if (!data.joined_date) addErr('joined_date', 'Joining date is required.');
  if (String(data.employment_type || '').toLowerCase().includes('fixed')) {
    if (!data.contract_end_date) {
      addErr('contract_end_date', 'Contract end date is required for Fixed-term employment.');
    } else if (data.contract_start_date && data.contract_end_date < data.contract_start_date) {
      addErr('contract_end_date', 'Contract end date must be on or after start date.');
    }
  }

  // FR-04: Salary & payment
  const basic = Number(String(data.basic_salary ?? '').replace(/[^0-9.-]/g, ''));
  if (data.basic_salary == null || data.basic_salary === '' || Number.isNaN(basic) || basic < 0) {
    addErr('basic_salary', 'Basic salary/rate must be a non-negative SGD amount.');
  }
  if (!String(data.pay_frequency || '').trim()) addErr('pay_frequency', 'Payment frequency is required.');
  if (!data.salary_effective_date) addErr('salary_effective_date', 'Salary effective date is required.');

  // FR-05: Payment method (bank verification is warning only — does NOT block activation per FRS p.6)
  if (!String(data.payment_method || '').trim()) {
    addErr('payment_method', 'Payment method is required.');
  } else if (String(data.payment_method).toLowerCase().includes('bank')) {
    if (!String(data.bank_name || '').trim() || !String(data.bank_account_number || '').trim()) {
      addWarn('bank_account_number', 'Bank details incomplete — verify before salary payment release.');
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    decision: evaluateResidencyDecision(data),
  };
}

/**
 * Check for reporting manager cycle (A -> B -> A) or self-reporting (FR-03).
 */
export function hasManagerCycle(employeeId, managerId, managerMap) {
  if (!managerId) return false;
  if (String(managerId) === String(employeeId)) return true;
  const visited = new Set([String(employeeId)]);
  let cur = String(managerId);
  while (cur) {
    if (visited.has(cur)) return true;
    visited.add(cur);
    cur = managerMap.get(cur) || '';
  }
  return false;
}

/**
 * Pick best matching effective-dated rate row from public.statutory_rate_tables.
 */
export function pickStatutoryRate(rateRows, { ruleType, residencyClass, prArrangement, age, periodDate }) {
  const d = String(periodDate).slice(0, 10);
  const candidates = rateRows.filter((r) => {
    if (!r.is_active || r.rule_type !== ruleType) return false;
    const from = String(r.effective_from).slice(0, 10);
    const to = r.effective_to ? String(r.effective_to).slice(0, 10) : null;
    if (from > d || (to && to < d)) return false;
    if (r.residency_class !== 'ALL' && r.residency_class !== residencyClass) return false;
    if (ruleType === 'CPF' && prArrangement && r.pr_arrangement !== 'ALL' && r.pr_arrangement !== prArrangement) {
      return false;
    }
    if (age != null && (age < Number(r.min_age || 0) || age > Number(r.max_age || 150))) return false;
    return true;
  });
  candidates.sort((a, b) => String(b.effective_from).localeCompare(String(a.effective_from)));
  return candidates[0] || null;
}

/**
 * Exact FRS p.5 payroll calculation contract:
 *  Gross = basic + allowances + otPay + otherEarnings
 *  NetPay = Gross - employeeCpf - otherLawfulDeductions
 *  EmployerPayrollCost = Gross + employerCpf + foreignWorkerLevy + sdl + otherEmployerCosts
 * Employee CPF is withheld from Gross — NEVER double-counted as employer cost (AC-07).
 * Missing applicable CPF/levy config is flagged in `flags` instead of silently treated as 0.
 */
export function calculateFrsPayrollLine({
  basicSalary = 0,
  allowances = 0,
  otPay = 0,
  otherEarnings = 0,
  otherDeductions = 0,
  decision,
  rateRows = [],
  periodDate,
  roundingMode = 'HALF_UP',
}) {
  const round2 = (n) => {
    const val = Number(n || 0);
    if (roundingMode === 'DOWN') return Math.floor(val * 100) / 100;
    return Math.round((val + Number.EPSILON) * 100) / 100;
  };

  const flags = [];
  const grossEarnings = round2(Number(basicSalary) + Number(allowances) + Number(otPay) + Number(otherEarnings));

  let employeeCpf = 0;
  let employerCpf = 0;
  let foreignWorkerLevy = 0;
  let sdl = 0;
  let shg = 0;

  if (decision.cpfEnabled) {
    const cpfRule = pickStatutoryRate(rateRows, {
      ruleType: 'CPF',
      residencyClass: decision.residencyClass,
      prArrangement: decision.cpfArrangement,
      age: decision.age,
      periodDate,
    });
    if (!cpfRule) {
      flags.push('MISSING_CPF_RATE_CONFIG');
    } else {
      const base = cpfRule.wage_ceiling != null ? Math.min(grossEarnings, Number(cpfRule.wage_ceiling)) : grossEarnings;
      employeeCpf = round2(base * Number(cpfRule.employee_rate || 0));
      employerCpf = round2(base * Number(cpfRule.employer_rate || 0));
    }
  }

  if (decision.levyApplicable) {
    if (decision.levyAmountSgd == null) {
      flags.push('MISSING_LEVY_AMOUNT_CONFIG');
    } else {
      foreignWorkerLevy = round2(decision.levyAmountSgd);
    }
  }

  const sdlRule = pickStatutoryRate(rateRows, {
    ruleType: 'SDL',
    residencyClass: 'ALL',
    age: decision.age,
    periodDate,
  });
  if (sdlRule) {
    const base = sdlRule.wage_ceiling != null ? Math.min(grossEarnings, Number(sdlRule.wage_ceiling)) : grossEarnings;
    sdl = round2(sdlRule.flat_amount != null ? Number(sdlRule.flat_amount) : base * Number(sdlRule.employer_rate || 0));
  } else {
    flags.push('MISSING_SDL_RATE_CONFIG');
  }

  const shgRule = pickStatutoryRate(rateRows, {
    ruleType: 'SHG',
    residencyClass: decision.residencyClass,
    age: decision.age,
    periodDate,
  });
  if (shgRule) {
    shg = round2(shgRule.flat_amount != null ? Number(shgRule.flat_amount) : grossEarnings * Number(shgRule.employee_rate || 0));
  }

  const netPayable = round2(Math.max(0, grossEarnings - employeeCpf - shg - Number(otherDeductions)));
  const employerPayrollCost = round2(grossEarnings + employerCpf + foreignWorkerLevy + sdl);

  return {
    grossEarnings,
    employeeCpf,
    employerCpf,
    foreignWorkerLevy,
    sdl,
    shg,
    netPayable,
    employerPayrollCost,
    flags,
  };
}
