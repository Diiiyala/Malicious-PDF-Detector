const LABELS = {
  'eval() function': 'دالة {eval()}',
  'exec() function': 'دالة {exec()}',
  'Charcode obfuscation': 'تمويه النص برموز الأحرف',
  'Remote document opening': 'فتح مستند خارجي',
  'URL launching': 'فتح رابط',
  'Embedded HTML Script tag': 'وسم سكريبت HTML مضمَّن',
  'JS Beacon': 'إشارة تتبع عبر جافاسكريبت',
  'WebSocket C2 Channel': 'قناة تحكم عبر {WebSocket}',
  'FormCalc Post() Arbitrary Header Injection': 'حقن ترويسات اعتباطية عبر {FormCalc Post()}',
  'Parameter/Header Injection Attempt': 'محاولة حقن معاملات أو ترويسات',
  'Ransomware Indicators': 'مؤشرات برنامج فدية',
  'Registry Tampering': 'مؤشرات عبث بسجل النظام {Registry}',
  'Security Disabling': 'مؤشرات تعطيل برامج الحماية',
  'Stealer/Spyware': 'مؤشرات سرقة بيانات أو تجسس',
  'Environment Leak': 'مؤشرات تسريب متغيرات البيئة',
  'XFA/SOAP Attack': 'نمط هجوم {XFA/SOAP}',
  'XXE Injection Attempt': 'محاولة حقن {XXE}',
  'EICAR Standard Anti-Virus Test File': 'ملف {EICAR} القياسي لاختبار مضادات الفيروسات',
  'Possible Shellcode Stream': 'احتمال وجود {Shellcode}',
  'Highly Random Data (Encrypted/Compressed)': 'بيانات عشوائية جدًا (مشفّرة أو مضغوطة)',
  'Minified/Compressed Text': 'نص مصغّر أو مضغوط',
  'Obfuscated Content': 'محتوى مموّه',
  'Windows executable (MZ)': 'ملف تنفيذي لنظام {Windows}',
  'Linux executable (ELF)': 'ملف تنفيذي لنظام {Linux}',
  'macOS executable (Mach-O)': 'ملف تنفيذي لنظام {macOS}',
  'Java class / Mach-O universal binary': 'ملف {Java} أو ملف تنفيذي لنظام {macOS}',
  'Script (shebang)': 'سكريبت تنفيذي',
};

const TEMPLATES = [
  ['Malformed structure repaired and analyzed', 'بنية الملف تالفة، وتم إصلاحها وتحليلها'],
  ['Malformed PDF structure detected (Potential Evasion/Corruption)', 'بنية ملف PDF غير سليمة (تلف أو محاولة تهرّب من الفحص)'],
  ['Stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوز أحد أجزاء الملف حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ["Embedded file '*' exceeded memory limits while decompressing (Potential Decompression Bomb)", 'تجاوز الملف المرفق $1 حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ['Metadata stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوزت البيانات الوصفية حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ['JavaScript stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوز سكريبت جافاسكريبت حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ['XFA stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوز نموذج {XFA} حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ['PostScript function stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوزت دالة {PostScript} حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],
  ['Embedded-file stream exceeded memory limits while decompressing (Potential Decompression Bomb)', 'تجاوز ملف مضمَّن حد الذاكرة عند فك الضغط (احتمال قنبلة فك الضغط)'],

  ['Suspicious Scripting found in malformed object', 'سكريبت مشبوه داخل عنصر غير سليم'],
  ['Suspicious Scripting found in Names: *', 'سكريبت مشبوه في شجرة الأسماء: $1'],
  ['Suspicious Scripting found', 'سكريبت مشبوه'],
  ['Form submission trigger (/SubmitForm) found in raw data', 'أمر إرسال نموذج ({/SubmitForm}) في البيانات الخام'],
  ['Scripting indicators found in raw binary data (*)', 'مؤشرات على وجود سكريبت في البيانات الخام ($1)'],
  ['RichMedia object (Potential exploit carrier) found in raw data', 'عنصر وسائط غنية {RichMedia} في البيانات الخام (قد يحتوي على شيفرة لاستغلال ثغرة)'],
  ['Custom encryption filter (/Crypt) found in raw data', 'مرشّح تشفير مخصص ({/Crypt}) في البيانات الخام'],
  ['Suspicious compression filter (/JBIG2Decode) detected', 'مرشّح ضغط مشبوه ({/JBIG2Decode})'],
  ['Specific threats detected: XFA/SOAP Attack', 'نمط هجوم {XFA/SOAP}'],
  ['Specific threats detected: Environment Leak Pattern (LibreOffice)', 'نمط تسريب متغيرات البيئة ({LibreOffice})'],
  ['XSS injection attempt detected via HTML tag', 'محاولة حقن {XSS} عبر وسم HTML'],
  ['XSS injection attempt detected (*)', 'محاولة حقن {XSS}: $1'],

  ['Unterminated or oversized * string (only the first * bytes were analyzed)', 'نص $1 غير مغلق أو طويل جدًا (تم تحليل أول $2 بايت فقط)'],
  ['Excessive * strings, scan limit reached and the rest were not analyzed (Potential Denial of Service)', 'عدد مفرط من نصوص $1، ووصل الفحص إلى الحد الأقصى ولم يُحلَّل الباقي (احتمال محاولة تعطيل الخدمة)'],
  ["Obfuscated URI detected (escaped encoding decodes to '*')", 'رابط مموّه بالترميز، وأصله: $1'],
  ["Hex-encoded URI detected ('*')", 'رابط مكتوب بالترميز الست عشري: $1'],
  ["Suspicious URI detected ('*')", 'رابط مشبوه: $1'],
  ["Remote path detected (/F) ('*')", 'مسار خارجي ({/F}): $1'],

  ['Code-related text written on the page, not executable content', 'شيفرة مكتوبة كنص في الصفحة، وليست قابلة للتنفيذ'],
  ['Hidden JS-staged URLs detected: [ * ]', 'روابط مخفية داخل جافاسكريبت: $1'],
  ['UNC path detected (Potential NTLM Hash Theft): *', 'مسار شبكة {UNC} (احتمال سرقة قيم تجزئة {NTLM}): $1'],
  ['Suspicious hosts detected: *', 'نطاقات مشبوهة: $1'],
  ['Suspicious link detected (*)', 'رابط مشبوه: $1'],
  ['Direct IP access detected: *', 'اتصال مباشر بعنوان {IP}: $1'],
  ['Malicious parameter key detected in URL', 'معامل خبيث داخل رابط'],
  ['Cryptocurrency address found (Potential Ransomware)', 'عنوان عملة رقمية (احتمال برنامج فدية)'],
  ['NTLM Relay attack pattern confirmed (GoToE + UNC)', 'نمط يطابق هجوم {NTLM Relay} ({GoToE + UNC})'],
  ['High-confidence obfuscated script detected', 'سكريبت مموّه (بدرجة ثقة عالية)'],
  ['Multi-stage virus detected', 'مؤشرات على برنامج خبيث متعدد المراحل'],
  ['* (Entropy: *)', '$1 (درجة العشوائية: $2)'],
  ['Scripting execution pattern detected (*)', 'نمط تنفيذ سكريبت: $1'],
  ['Logic obfuscation detected (*)', 'محاولة تمويه منطق الشيفرة ($1)'],

  ['Multiple execution triggers (/OpenAction & /AA)', 'أكثر من مشغّل تلقائي ({/OpenAction} و{/AA})'],
  ['Automatic execution trigger (/OpenAction) executing Action (*)', 'مشغّل تلقائي عند الفتح ({/OpenAction}) ينفّذ الإجراء $1'],
  ['Automatic execution trigger (/OpenAction) detected', 'مشغّل تلقائي عند الفتح ({/OpenAction})'],
  ['Automatic execution trigger (/OpenAction)', 'مشغّل تلقائي عند الفتح ({/OpenAction})'],
  ['OpenAction triggers URI: *', 'يفتح الملف رابطًا تلقائيًا عند فتحه: $1'],
  ['Event-based execution trigger (/AA)', 'مشغّل مرتبط بحدث ({/AA})'],
  ['Event-based execution trigger (Mouse-over /E)', 'مشغّل يعمل عند مرور المؤشر ({/E})'],
  ['Event-based execution trigger (Page Visibility/Close)', 'مشغّل يعمل عند ظهور الصفحة أو إغلاقها'],
  ['Embedded execution trigger (/GoToE)', 'مشغّل يفتح ملفًا مضمَّنًا ({/GoToE})'],
  ['Document-level automatic execution trigger (/Names -> /JavaScript)', 'سكريبت يعمل تلقائيًا على مستوى المستند ({/Names -> /JavaScript})'],
  ['Automatic triggers (/AA) detected', 'مشغّلات تلقائية ({/AA})'],
  ['Automatic triggers (/AA)', 'مشغّلات تلقائية ({/AA})'],
  ['Silent background trigger detected', 'مشغّل صامت يعمل في الخلفية'],
  ['Silent page trigger (/O or /C)', 'مشغّل صامت عند فتح الصفحة أو إغلاقها ({/O} أو {/C})'],
  ['SubmitForm configured to leak data as HTML (Flags 4)', 'إرسال النموذج مضبوط لتسريب البيانات بصيغة HTML ({Flags 4})'],
  ['SubmitForm configured to leak entire PDF (Flags 256)', 'إرسال النموذج مضبوط لتسريب ملف PDF كاملًا ({Flags 256})'],
  ['SubmitForm triggered with Flags: *', 'إرسال نموذج بالإعدادات: $1'],
  ['Clickjacking Suspicious invisible button grid detected', 'شبكة أزرار غير مرئية مشبوهة (اختطاف النقرات)'],
  ["A Clickjacking overlay uses a * trigger to redirect the user to *", 'طبقة لاختطاف النقرات تستخدم الإجراء $1 لتحويل المستخدم إلى $2'],
  ["A Clickjacking overlay uses a * trigger to submit the user's data to *", 'طبقة لاختطاف النقرات تستخدم الإجراء $1 لإرسال بيانات المستخدم إلى $2'],
  ['A Clickjacking overlay uses a * trigger to import external data from *', 'طبقة لاختطاف النقرات تستخدم الإجراء $1 لاستيراد بيانات خارجية من $2'],
  ['A Clickjacking overlay uses an unidentified trigger', 'طبقة لاختطاف النقرات تستخدم إجراءً غير معروف'],
  ['A Clickjacking overlay uses a * trigger', 'طبقة لاختطاف النقرات تستخدم الإجراء $1'],
  ['Stored XSS injection attempt detected in Annotation field (/T): *', 'محاولة حقن {XSS} مخزّنة في حقل التعليق ({/T}): $1'],
  ['External data import trigger (/ImportData) pointing to: (*)', 'إجراء استيراد بيانات خارجية ({/ImportData}) من: $1'],
  ['Suspicious /GoToE pointing to: *', 'إجراء {/GoToE} مشبوه يشير إلى: $1'],
  ['Form GoToE pointing to: (*)', 'إجراء {GoToE} في نموذج يشير إلى: $1'],
  ['Form Field Action (*) pointing to: (*)', 'إجراء $1 في حقل نموذج يشير إلى: $2'],
  ['Form Field Action (*)', 'إجراء $1 في حقل نموذج'],
  ['Annotation (*) pointing to: (*)', 'إجراء $1 في عنصر بالصفحة يشير إلى: $2'],
  ['Annotation (*)', 'إجراء $1 في عنصر بالصفحة'],
  ['Bookmark (*)', 'إجراء $1 في إشارة مرجعية'],
  ['Could not access document pages array', 'تعذر الوصول إلى صفحات المستند'],

  ['Optional Content Groups (OCG) detected - Suspicious JavaScript coupling (Scripts: *)', 'طبقات اختيارية ({OCG}) مرتبطة بجافاسكريبت بشكل مشبوه (السكريبتات: $1)'],
  ['Optional Content Groups (OCG) detected - Suspicious JavaScript coupling', 'طبقات اختيارية ({OCG}) مرتبطة بجافاسكريبت بشكل مشبوه'],
  ['Optional Content Groups (OCG) detected - Suspicious Automatic Trigger coupling (Potential Hidden Layer Exploit)', 'طبقات اختيارية ({OCG}) مرتبطة بمشغّل تلقائي بشكل مشبوه (احتمال استغلال طبقة مخفية)'],
  ['PDF 2.0 Associated Files (/AF) detected (Failed to parse details)', 'ملفات مرتبطة بالمستند ({/AF}) تعذرت قراءة تفاصيلها'],
  ['PDF 2.0 Associated Files (/AF) detected: (*)', 'ملفات مرتبطة بالمستند ({/AF}): $1'],
  ['Embedded Files detected in Names: *', 'ملفات مضمَّنة في المستند: $1'],
  ["Embedded file attached to a page: '*'", 'ملف مرفق بإحدى الصفحات: $1'],
  ["Embedded file '*' uses a hidden text-direction character to disguise its extension", 'الملف المرفق $1 يستخدم رمزًا مخفيًا لاتجاه النص لإخفاء امتداده'],
  ["Embedded file '*' has a double extension (*) disguising an executable", 'الملف المرفق $1 له امتداد مزدوج ($2) يخفي ملفًا تنفيذيًا'],
  ["Embedded file '*' is an executable/script file (*)", 'الملف المرفق $1 ملف تنفيذي أو سكريبت ($2)'],
  ["Embedded file '*' is a macro-enabled Office document (*)", 'الملف المرفق $1 مستند Office يحتوي على وحدات ماكرو ($2)'],
  ["Embedded file '*' contains an executable payload: *", 'الملف المرفق $1 يحتوي على حمولة تنفيذية: $2'],
  ['Suspicious key detected in NameTree: *', 'مفتاح مشبوه في شجرة الأسماء: $1'],
  ['Malformed NameTree leaf (* entries in a key/value array)', 'جزء غير سليم في شجرة الأسماء (عدد العناصر: $1)'],
  ['Entry [*] points to an empty object', 'العنصر $1 يشير إلى كائن فارغ'],
  ['Could not parse object for [*] - potential corruption', 'تعذرت قراءة الكائن $1 (احتمال تلف)'],
  ['Unknown NameTree entries found: *', 'عناصر غير معروفة في شجرة الأسماء: $1'],
  ['NameTree branch could not be parsed: *', 'تعذرت قراءة فرع من شجرة الأسماء: $1'],

  ['Obfuscated name object hides (*) - written as (*) to defeat signature matching', 'اسم مموّه يخفي $1، وكُتب بالشكل $2 لتفادي الكشف'],
  ['Name object written with unnecessary hex escapes (* resolves to *)', 'اسم مكتوب بترميز ست عشري غير ضروري ($1 يعني $2)'],
  ['Parser confusion: duplicate key (*) with conflicting values - readers may follow different targets - the hidden value uses escaped encoding to evade string matching [*]', 'تضليل برامج القراءة: المفتاح $1 مكرر بقيم متعارضة، وقد يتبع كل برنامج هدفًا مختلفًا. القيمة المخفية مموّهة بالترميز لتفادي الكشف: $2'],
  ['Parser confusion: duplicate key (*) with conflicting values - readers may follow different targets [*]', 'تضليل برامج القراءة: المفتاح $1 مكرر بقيم متعارضة، وقد يتبع كل برنامج هدفًا مختلفًا: $2'],
  ['Duplicate key (*) with conflicting values [*]', 'المفتاح $1 مكرر بقيم متعارضة: $2'],
  ['Duplicate action key (*) defined * times in one dictionary', 'مفتاح الإجراء $1 مكرر في العنصر نفسه (عدد المرات: $2)'],
  ["Malformed PDF header (Found: '*' instead of %PDF- signature)", 'ترويسة PDF غير سليمة (وُجد $1 بدلًا من {%PDF-})'],
  ['Multiple PDF headers detected (* found - potential spoofing)', 'أكثر من ترويسة PDF (العدد: $1، احتمال تزييف)'],
  ['PDF signature is not at the start (Offset: * bytes - potential hiding)', 'ترويسة PDF ليست في بداية الملف (بعد $1 بايت، احتمال إخفاء)'],
  ['PDF version missing or malformed in header', 'إصدار PDF مفقود أو غير سليم في الترويسة'],
  ['Encrypted PDF (Restricted access)', 'ملف PDF مشفّر (وصول مقيّد)'],

  ['Scripting indicator found in font object', 'مؤشر على وجود سكريبت داخل خط'],
  ['Remote resource reference detected (Path: *)', 'إشارة إلى مورد خارجي: $1'],
  ['Suspicious code was found in a PostScript calculation function', 'شيفرة مشبوهة داخل دالة حسابية {PostScript}'],
  ['Suspicious stream filter (*) detected', 'مرشّح بيانات مشبوه ($1)'],

  ['Suspicious keywords detected (*)', 'كلمات مشبوهة: $1'],
  ['Hacking tools detected (*)', 'إشارة إلى أدوات اختراق: $1'],
  ['Suspicious metadata source detected (*)', 'مصدر مشبوه في البيانات الوصفية: $1'],
  ['Long metadata field detected (*: * chars)', 'حقل طويل في البيانات الوصفية ($1، عدد الأحرف: $2)'],
  ['Future creation date detected (*)', 'تاريخ إنشاء في المستقبل ($1)'],
  ['Future modification date detected (*)', 'تاريخ تعديل في المستقبل ($1)'],
  ['Timestamp anomaly detected (Created: *, Modified: *)', 'تعارض في التواريخ (الإنشاء: $1، التعديل: $2)'],

  ['Text extraction skipped (Malformed or missing Pages tree)', 'تعذر استخراج النص (شجرة الصفحات تالفة أو مفقودة)'],
  ["Hidden text detected (Tiny Font: *pt): '*'", 'نص مخفي بخط صغير جدًا (الحجم: $1): $2'],
  ["Hidden text detected (Off-Canvas at *,*): '*'", 'نص مخفي خارج حدود الصفحة (الموضع: $1، $2): $3'],
];

const RISK_LEVELS = {
  'LOW RISK': 'خطورة منخفضة',
  'MEDIUM RISK': 'خطورة متوسطة',
  'HIGH RISK': 'خطورة عالية',
  UNKNOWN: 'غير معروفة',
};

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const RULES = TEMPLATES.map(([en, ar]) => [
  new RegExp(`^${en.split('*').map(escapeRegExp).join('(.*?)')}$`, 's'),
  ar,
]);

const FOUND_SUFFIX = / \(Found: '(.*)'(?:, \+(\d+) more)?\)$/s;
const OBFUSCATED_SUFFIX = / \(The (.+?) action is obfuscated as (.+)\)$/s;
const DECOY_SUFFIX = ' (The displayed target may be a decoy - a duplicate action in the same object points elsewhere; see the parser-confusion finding)';

const isolate = (text) => `\u2068${text}\u2069`;
const render = (template) => template.replace(/\{([^}]+)\}/g, (_, token) => isolate(token));
const value = (text) => (Object.hasOwn(LABELS, text) ? render(LABELS[text]) : isolate(text));

const translateCore = (text) => {
  if (Object.hasOwn(LABELS, text)) return render(LABELS[text]);

  for (const [pattern, ar] of RULES) {
    const match = pattern.exec(text);
    if (match) return render(ar).replace(/\$(\d)/g, (_, n) => value(match[n]));
  }
  return null;
};

export const translateThreat = (text) => {
  let core = text;
  let suffix = '';

  if (core.endsWith(DECOY_SUFFIX)) {
    core = core.slice(0, -DECOY_SUFFIX.length);
    suffix = ' (قد يكون الهدف الظاهر مضللًا، لأن إجراءً مكررًا في العنصر نفسه يشير إلى مكان آخر)';
  }

  const obfuscated = OBFUSCATED_SUFFIX.exec(core);
  if (obfuscated) {
    core = core.slice(0, obfuscated.index);
    suffix = ` (الإجراء ${isolate(obfuscated[1])} مموّه بالشكل ${isolate(obfuscated[2])})${suffix}`;
  }

  const found = FOUND_SUFFIX.exec(core);
  if (found) {
    const values = found[1].split("', '").map(value).join('، ');
    const more = found[2] ? `، و${isolate(found[2])} أخرى` : '';
    core = core.slice(0, found.index);
    suffix = ` (وُجد: ${values}${more})${suffix}`;
  }

  const translated = translateCore(core);
  return translated === null ? text : translated + suffix;
};

export const translateRiskLevel = (level) => RISK_LEVELS[level] || level;
