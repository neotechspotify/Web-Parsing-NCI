export const DEFAULT_REPORT_SOURCE =
  'Berasal dari informasi kerentanan yang diterima melalui email Kemenkes CSIRT (csirt@kemkes.go.id)';

export interface VulnPreset {
  name: string;
  category: string;
  owasp: string;
  defaultSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  defaultPath: string;
  techDescription: (appName: string, targetUrl: string, path: string) => string;
  pocNarrative: (appName: string, targetUrl: string, path: string, captions: string[]) => string;
  impact: (appName: string) => string;
  recommendationsShort: string;
  recommendationsMedium: string;
  recommendationsLong: string;
  conclusionItem: (appName: string, targetUrl: string, path: string, severity: string) => string;
  recommendations: string[];
}

export const VULN_PRESETS: Record<string, VulnPreset> = {
  'IDOR (Insecure Direct Object Reference)': {
    name: 'Insecure Direct Object Reference (IDOR)',
    category: 'Broken Access Control',
    owasp: 'A01:2025',
    defaultSeverity: 'CRITICAL',
    defaultPath: '/new_pasiens/edit/*',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Insecure Direct Object Reference (IDOR) pada aplikasi ${targetUrl} memungkinkan pengguna yang terautentikasi mengakses atau memanipulasi objek referensi internal (seperti ID pengguna, ID dokumen, atau nomor transaksi) secara langsung pada parameter permintaan tanpa adanya validasi otorisasi di sisi server. Kondisi ini dapat dimanfaatkan oleh penyerang untuk melihat, mengubah, atau menghapus data milik pengguna lain secara tidak sah, yang membuka peluang terjadinya kebocoran informasi sensitif, perusakan integritas data, hingga eskalasi hak akses di dalam sistem.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan halaman identifikasi parameter ID pada URL';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan data pengguna lain yang berhasil diakses tanpa otorisasi';
      return `Pada ${cap1}, terlihat parameter ID pada URL yang digunakan untuk mengakses data pengguna pada endpoint ${path} melalui peramban web. Pengujian ini dilakukan untuk mengetahui apakah aplikasi melakukan verifikasi hak kepemilikan data sebelum menyajikan informasi. Selanjutnya, pada ${cap2}, setelah nilai ID diubah secara manual menjadi identifier milik pengguna lain, sistem tetap memberikan akses dan menampilkan rincian data pribadi pengguna lain tersebut tanpa verifikasi hak akses di sisi server. Kondisi tersebut menunjukkan bahwa aplikasi belum menerapkan mekanisme otorisasi objek yang memadai, sehingga pihak yang tidak berhak dapat mengakses data pengguna lain.`;
    },
    impact: (appName) =>
      `Kerentanan Insecure Direct Object Reference (IDOR). Kondisi ini memungkinkan pengguna yang tidak memiliki kewenangan mengakses objek atau data milik pengguna lain melalui manipulasi referensi objek. Apabila berhasil dieksploitasi, kondisi ini dapat mengakibatkan pengungkapan atau modifikasi data secara tidak sah serta meningkatkan risiko terhadap kerahasiaan dan integritas data dalam aplikasi ${appName}.`,
    recommendationsShort:
      'Menambahkan validasi otorisasi kepemilikan objek di sisi server pada endpoint yang menggunakan parameter ID serta menonaktifkan akses langsung ke objek tanpa verifikasi hak akses pengguna.',
    recommendationsMedium:
      'Menerapkan kontrol akses berbasis peran (Role-Based Access Control / RBAC) secara konsisten di seluruh controller dan API serta mengganti sequential integer ID dengan identifier yang tidak mudah ditebak (seperti UUID v4).',
    recommendationsLong:
      'Menerapkan standar Secure Coding terkait manajemen otorisasi objek serta melakukan audit kode dan pengujian keamanan aplikasi (penetration testing) secara berkala.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan Insecure Direct Object Reference (IDOR) dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena tidak adanya validasi otorisasi kepemilikan objek di sisi server terhadap parameter referensi yang dikirimkan pengguna. Kondisi tersebut memungkinkan pihak yang tidak berwenang melihat, mengubah, atau mengambil data milik pengguna lain secara tidak sah. Disarankan agar pengelola aplikasi segera menerapkan pemeriksaan otorisasi objek berbasis peran di sisi server serta melakukan pengujian keamanan secara berkala.`,
    recommendations: [
      'Menambahkan validasi otorisasi kepemilikan objek di sisi server pada endpoint yang menggunakan parameter ID serta menonaktifkan akses langsung ke objek tanpa verifikasi hak akses pengguna.',
      'Menerapkan kontrol akses berbasis peran (Role-Based Access Control / RBAC) secara konsisten di seluruh controller dan API serta mengganti sequential integer ID dengan identifier yang tidak mudah ditebak (seperti UUID v4).',
      'Menerapkan standar Secure Coding terkait manajemen otorisasi objek serta melakukan audit kode dan pengujian keamanan aplikasi (penetration testing) secara berkala.'
    ]
  },

  'Weak Password Requirements': {
    name: 'Weak Password Requirements',
    category: 'Identification and Authentication Failures',
    owasp: 'A03:2025',
    defaultSeverity: 'CRITICAL',
    defaultPath: '/',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Weak Password Requirements pada aplikasi ${targetUrl} memungkinkan pengguna mendaftarkan atau memperbarui kata sandi menggunakan kombinasi yang sangat sederhana tanpa adanya validasi kompleksitas maupun batasan panjang minimum dari sistem. Kondisi ini dapat dimanfaatkan oleh penyerang untuk melakukan serangan berbasis tebakan kredensial seperti brute-force atau dictionary attack secara efektif, yang membuka peluang terjadinya pengambilalihan akun (account takeover), akses tidak sah ke dalam fitur internal aplikasi, hingga kompromi data sensitif pengguna atau hak akses administratif.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan proses enumerasi username pada portal autentikasi';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan aplikasi berhasil login menggunakan kredensial default';
      return `Pada ${cap1}, dilakukan proses enumerasi pada portal terkait untuk mengidentifikasi informasi username yang berpotensi digunakan sebagai kredensial pada portal ${targetUrl}. Username yang diperoleh kemudian digunakan untuk melakukan pengujian autentikasi menggunakan password default yang diduga masih berlaku. Selanjutnya, pada ${cap2}, hasil pengujian menunjukkan bahwa proses login berhasil dilakukan menggunakan kredensial tersebut dan sistem menampilkan menu navigasi utama serta data akun. Kondisi tersebut menunjukkan bahwa penerapan kebijakan password dan mekanisme autentikasi pada aplikasi masih belum memadai.`;
    },
    impact: (appName) =>
      `Kerentanan Weak Password Requirements. Kondisi ini memungkinkan kredensial pengguna ditebak atau disalahgunakan oleh pihak yang tidak berwenang melalui serangan brute-force maupun penggunaan password default. Apabila berhasil dieksploitasi, kondisi ini berpotensi menyebabkan akses tidak sah ke dalam akun, pengungkapan data, serta risiko serangan lanjutan terhadap sistem ${appName}.`,
    recommendationsShort:
      'Mewajibkan seluruh akun mengganti kata sandi default atau kata sandi lemah serta mengaktifkan pembatasan percobaan login (rate limiting / account lockout) atau CAPTCHA pada halaman autentikasi.',
    recommendationsMedium:
      'Menerapkan kebijakan kata sandi yang ketat (minimal 8–12 karakter dengan kombinasi huruf besar, huruf kecil, angka, dan simbol), menerapkan Multi-Factor Authentication (MFA/2FA), serta mengatur idle session timeout 15–30 menit.',
    recommendationsLong:
      'Menerapkan evaluasi berkala terhadap manajemen identitas dan sesi sesuai prinsip Least Privilege, force password change terjadwal, serta pemantauan aktivitas login anomali secara berkelanjutan.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan Weak Password Requirements dengan tingkat risiko ${severity} ditemukan pada mekanisme autentikasi aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena kebijakan kompleksitas kata sandi dan pembatasan percobaan login belum diterapkan secara memadai. Kondisi tersebut memungkinkan pihak yang tidak berwenang menebak kredensial dan mengambil alih akun pengguna secara tidak sah. Disarankan agar pengelola aplikasi segera mewajibkan kebijakan kata sandi yang kuat, mengaktifkan rate limiting atau MFA, serta mengevaluasi manajemen akses secara berkala.`,
    recommendations: [
      'Mewajibkan seluruh akun mengganti kata sandi default atau kata sandi lemah serta mengaktifkan pembatasan percobaan login (rate limiting / account lockout) atau CAPTCHA pada halaman autentikasi.',
      'Menerapkan kebijakan kata sandi yang ketat (minimal 8–12 karakter dengan kombinasi huruf besar, huruf kecil, angka, dan simbol), menerapkan Multi-Factor Authentication (MFA/2FA), serta mengatur idle session timeout 15–30 menit.',
      'Menerapkan evaluasi berkala terhadap manajemen identitas dan sesi sesuai prinsip Least Privilege, force password change terjadwal, serta pemantauan aktivitas login anomali secara berkelanjutan.'
    ]
  },

  'Directory Listing': {
    name: 'Directory Listing',
    category: 'Security Misconfiguration',
    owasp: 'A05:2025',
    defaultSeverity: 'MEDIUM',
    defaultPath: '/uploads/',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Directory Listing pada web server ${targetUrl} terjadi akibat konfigurasi server yang mengizinkan penjelajahan indeks direktori (Index of /) ketika berkas indeks default (seperti index.html atau index.php) tidak ditemukan pada suatu direktori. Hal ini memungkinkan pengguna atau penyerang untuk melihat struktur berkas, berkas konfigurasi cadangan, dokumen unggahan pengguna, serta informasi internal lainnya secara bebas.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Directory Listing pada path /files';
      return `Pada ${cap1}, dilakukan pengujian terhadap web server aplikasi ${targetUrl} dengan mengakses path direktori ${path} secara langsung melalui peramban web. Pengujian ini dilakukan untuk mengetahui apakah web server menerapkan mekanisme proteksi akses direktori atau mengizinkan pengindeksan direktori secara terbuka. Berdasarkan hasil pengujian pada ${cap1}, web server menampilkan halaman 'Index of ${path}' secara publik lengkap dengan daftar file internal seperti Parent Directory dan dokumen file internal beserta informasi tanggal modifikasi serta ukuran file. Kondisi tersebut menunjukkan bahwa web server tidak menonaktifkan fitur directory indexing, sehingga pihak yang tidak berwenang dapat melihat struktur folder dan mengunduh berkas internal tanpa melalui proses autentikasi atau otorisasi semestinya.`;
    },
    impact: (appName) =>
      `Kerentanan Directory Listing. Kondisi ini memungkinkan penyerang melakukan pengintaian (reconnaissance) serta melihat daftar berkas internal, berkas konfigurasi cadangan (.bak/.old), maupun dokumen sensitif yang tersimpan pada aplikasi ${appName}. Informasi yang terungkap dapat digunakan sebagai dasar untuk melancarkan serangan lanjutan yang lebih berbahaya.`,
    recommendationsShort:
      'Menonaktifkan fitur directory indexing pada konfigurasi web server (Options -Indexes pada Apache atau autoindex off; pada Nginx) serta menempatkan file indeks default pada direktori publik.',
    recommendationsMedium:
      'Mengatur izin hak akses (file permission) serta memindahkan berkas sensitif, dokumen internal, atau cadangan (backup) ke luar direktori document root publik agar hanya dapat diakses melalui mekanisme unduhan berotorisasi.',
    recommendationsLong:
      'Menerapkan standar hardening konfigurasi web server secara konsisten dan melakukan pemeriksaan konfigurasi keamanan (security configuration review) secara berkala di seluruh lingkungan aplikasi.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan Directory Listing dengan tingkat risiko ${severity} ditemukan pada path ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena fitur directory indexing pada web server masih aktif sehingga isi folder dapat diakses secara terbuka tanpa autentikasi. Kondisi tersebut berpotensi mengungkapkan struktur direktori, dokumen internal, maupun berkas cadangan sensitif kepada pihak yang tidak berwenang. Disarankan agar pengelola aplikasi segera menonaktifkan directory listing pada konfigurasi web server dan melakukan tinjauan keamanan berkala.`,
    recommendations: [
      'Menonaktifkan fitur directory indexing pada konfigurasi web server (Options -Indexes pada Apache atau autoindex off; pada Nginx) serta menempatkan file indeks default pada direktori publik.',
      'Mengatur izin hak akses (file permission) serta memindahkan berkas sensitif, dokumen internal, atau cadangan (backup) ke luar direktori document root publik agar hanya dapat diakses melalui mekanisme unduhan berotorisasi.',
      'Menerapkan standar hardening konfigurasi web server secara konsisten dan melakukan pemeriksaan konfigurasi keamanan (security configuration review) secara berkala di seluruh lingkungan aplikasi.'
    ]
  },

  'Broken Access Control': {
    name: 'Broken Access Control',
    category: 'Broken Access Control',
    owasp: 'A01:2025',
    defaultSeverity: 'HIGH',
    defaultPath: '/admin/dashboard',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Broken Access Control pada aplikasi ${targetUrl} terjadi ketika pembatasan terhadap apa yang diizinkan dilakukan oleh pengguna yang diautentikasi tidak ditegakkan dengan benar. Akibatnya, penyerang dapat mengeksploitasi kelemahan ini untuk mengakses fungsionalitas administratif, melihat data pengguna lain, mengubah konfigurasi sistem, atau memodifikasi data tanpa otorisasi yang sah.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan pengujian akses fitur admin dengan hak akses pengguna biasa';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan modul administratif yang berhasil diakses tanpa otorisasi';
      return `Pada ${cap1}, dilakukan pengujian dengan masuk menggunakan akun berhak akses rendah (regular user), kemudian mencoba mengakses endpoint dengan privilege tinggi pada ${path}. Pengujian ini bertujuan untuk memverifikasi keandalan penegakan hak akses pada level aplikasi. Selanjutnya, pada ${cap2}, sistem mengizinkan akses ke fungsi tersebut dan menampilkan modul kontrol administratif tanpa memvalidasi role atau kepemilikan hak administratif pengguna. Kondisi tersebut menunjukkan bahwa sistem belum menerapkan kontrol otorisasi yang memadai di sisi server.`;
    },
    impact: (appName) =>
      `Kerentanan Broken Access Control. Kondisi ini memungkinkan pihak yang tidak berwenang melakukan eskalasi hak akses (Privilege Escalation), mengakses data administratif rahasia, serta memodifikasi data operasional. Apabila berhasil dieksploitasi, kondisi ini berpotensi mengakibatkan pengambilalihan kendali pada aplikasi ${appName}.`,
    recommendationsShort:
      'Menutup akses sementara terhadap endpoint sensitif yang belum terproteksi serta menambahkan pengecekan role dan izin akses di sisi server pada endpoint tersebut.',
    recommendationsMedium:
      'Menerapkan kontrol otorisasi terpusat berbasis peran (RBAC) dengan prinsip Deny by Default pada seluruh controller, middleware, dan rute API internal.',
    recommendationsLong:
      'Menerapkan logging dan monitoring terhadap upaya akses ilegal, melakukan audit matriks hak akses secara berkala, serta menjalankan pengujian keamanan rutin.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan Broken Access Control dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena pembatasan hak akses di sisi server belum ditegakkan secara konsisten terhadap peran pengguna. Kondisi tersebut memungkinkan pengguna dengan hak akses rendah mengakses fungsi atau informasi sensitif tanpa otorisasi yang sah. Disarankan agar pengelola aplikasi menerapkan kontrol akses berbasis peran dengan prinsip deny by default serta melakukan audit matriks hak akses secara berkala.`,
    recommendations: [
      'Menutup akses sementara terhadap endpoint sensitif yang belum terproteksi serta menambahkan pengecekan role dan izin akses di sisi server pada endpoint tersebut.',
      'Menerapkan kontrol otorisasi terpusat berbasis peran (RBAC) dengan prinsip Deny by Default pada seluruh controller, middleware, dan rute API internal.',
      'Menerapkan logging dan monitoring terhadap upaya akses ilegal, melakukan audit matriks hak akses secara berkala, serta menjalankan pengujian keamanan rutin.'
    ]
  },

  'HTML Injection': {
    name: 'HTML Injection',
    category: 'Injection',
    owasp: 'A03:2025',
    defaultSeverity: 'MEDIUM',
    defaultPath: '/feedback/submit',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan HTML Injection terjadi ketika aplikasi ${targetUrl} menerima input dari pengguna yang mengandung tag HTML dan merendernya kembali ke antarmuka web tanpa proses sanitasi atau encoding yang memadai. Penyerang dapat menyisipkan elemen HTML berbahaya untuk memodifikasi tampilan halaman atau melakukan defacement visual dan phishing form.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan form input yang disisipkan elemen tag HTML';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan halaman web yang merender elemen HTML tiruan';
      return `Pada ${cap1}, dilakukan pengujian terhadap penanganan input pada halaman ${targetUrl} (${path}) dengan memasukkan payload tag HTML khusus pada kolom input formulir. Pengujian ini dilakukan untuk memastikan apakah aplikasi menerapkan sanitasi dan encoding terhadap karakter khusus HTML sebelum menyajikan data kembali ke peramban. Selanjutnya, pada ${cap2}, halaman web merender elemen HTML tersebut secara utuh tanpa proses encoding entitas HTML. Kondisi tersebut menunjukkan bahwa aplikasi rentan terhadap HTML Injection, yang berpotensi dimanfaatkan oleh penyerang untuk memanipulasi tampilan antarmuka (defacement) maupun melakukan rekayasa sosial dan pencurian kredensial (credential harvesting).`;
    },
    impact: (appName) =>
      `Kerentanan HTML Injection. Kondisi ini memungkinkan penyerang mengubah tampilan visual halaman web, menyisipkan formulir login palsu untuk mencuri kredensial pengguna (credential harvesting), serta menyesatkan pengguna resmi pada aplikasi ${appName}.`,
    recommendationsShort:
      'Melakukan sanitasi input dan HTML entity encoding pada karakter khusus (<, >, &, ", \') di parameter yang terdampak sebelum ditampilkan ke antarmuka pengguna.',
    recommendationsMedium:
      'Menerapkan template engine modern dengan auto-escaping/context-aware output encoding secara menyeluruh serta menerapkan header Content Security Policy (CSP).',
    recommendationsLong:
      'Menerapkan standar Secure Coding untuk validasi dan encoding data input/output serta melaksanakan audit keamanan kode secara berkala.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan HTML Injection dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena input pengguna yang memuat tag HTML dirender kembali ke antarmuka web tanpa proses sanitasi maupun encoding yang memadai. Kondisi tersebut memungkinkan penyerang memodifikasi tampilan halaman atau menyisipkan formulir phishing yang merugikan pengguna. Disarankan agar pengelola aplikasi menerapkan HTML entity encoding, Content Security Policy, serta audit kode keamanan secara berkala.`,
    recommendations: [
      'Melakukan sanitasi input dan HTML entity encoding pada karakter khusus (<, >, &, ", \') di parameter yang terdampak sebelum ditampilkan ke antarmuka pengguna.',
      'Menerapkan template engine modern dengan auto-escaping/context-aware output encoding secara menyeluruh serta menerapkan header Content Security Policy (CSP).',
      'Menerapkan standar Secure Coding untuk validasi dan encoding data input/output serta melaksanakan audit keamanan kode secara berkala.'
    ]
  },

  'XSS Reflected': {
    name: 'XSS (Cross-Site Scripting) Reflected',
    category: 'Injection',
    owasp: 'A03:2025',
    defaultSeverity: 'HIGH',
    defaultPath: '/search?q=',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Cross-Site Scripting (XSS) Reflected pada aplikasi ${targetUrl} terjadi ketika aplikasi menerima data dalam permintaan HTTP dan menyertakan data tersebut ke dalam respons langsung tanpa validasi atau encoding yang tepat. Skrip berbahaya dieksekusi di browser korban saat korban membuka tautan khusus yang dirancang oleh penyerang.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan pengiriman payload JavaScript pada parameter URL';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan kotak dialog eksekusi skrip JavaScript pada peramban web';
      return `Pada ${cap1}, dilakukan pengujian keamanan terhadap parameter masukan pada ${targetUrl} (${path}) dengan menyisipkan payload skrip JavaScript seperti <script>alert(document.domain)</script> pada parameter URL peramban. Pengujian ini bertujuan untuk menguji ada tidaknya validasi masukan serta context-aware output encoding pada respon server. Selanjutnya, pada ${cap2}, saat tautan tersebut diakses, peramban mengeksekusi skrip tersebut secara langsung dan memunculkan kotak dialog dengan domain target. Kondisi tersebut membuktikan bahwa aplikasi rentan terhadap Reflected Cross-Site Scripting (XSS), yang memungkinkan penyerang mencuri token sesi pengguna (session hijacking) dan membajak interaksi pengguna pada aplikasi.`;
    },
    impact: (appName) =>
      `Kerentanan XSS (Cross-Site Scripting) Reflected. Kondisi ini memungkinkan penyerang mencuri cookie sesi (session hijacking) maupun token autentikasi, mengarahkan korban ke situs berbahaya, serta melakukan aksi atas nama pengguna resmi pada aplikasi ${appName}.`,
    recommendationsShort:
      'Menerapkan validasi input dan output encoding pada parameter yang terdampak serta menambahkan atribut HttpOnly, Secure, dan SameSite pada seluruh cookie sesi.',
    recommendationsMedium:
      'Menerapkan Content Security Policy (CSP) yang ketat guna membatasi eksekusi inline script dan memastikan context-sensitive output encoding diterapkan di seluruh halaman aplikasi.',
    recommendationsLong:
      'Menerapkan standar Secure Coding untuk pencegahan injeksi skrip, automated security testing (SAST/DAST) dalam siklus pengembangan, serta evaluasi keamanan berkala.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan XSS (Cross-Site Scripting) Reflected dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena data input dalam permintaan HTTP dicerminkan kembali ke respons halaman tanpa validasi maupun output encoding yang tepat. Kondisi tersebut memungkinkan eksekusi skrip JavaScript berbahaya di peramban korban yang berisiko menyebabkan pencurian sesi pengguna. Disarankan agar pengelola aplikasi menerapkan output encoding, atribut cookie yang aman, serta pengujian keamanan aplikasi secara rutin.`,
    recommendations: [
      'Menerapkan validasi input dan output encoding pada parameter yang terdampak serta menambahkan atribut HttpOnly, Secure, dan SameSite pada seluruh cookie sesi.',
      'Menerapkan Content Security Policy (CSP) yang ketat guna membatasi eksekusi inline script dan memastikan context-sensitive output encoding diterapkan di seluruh halaman aplikasi.',
      'Menerapkan standar Secure Coding untuk pencegahan injeksi skrip, automated security testing (SAST/DAST) dalam siklus pengembangan, serta evaluasi keamanan berkala.'
    ]
  },

  'XSS Stored': {
    name: 'XSS (Cross-Site Scripting) Stored',
    category: 'Injection',
    owasp: 'A03:2025',
    defaultSeverity: 'HIGH',
    defaultPath: '/profile/update',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Cross-Site Scripting (XSS) Stored (Persistent) terjadi ketika input berbahaya dari pengguna disimpan secara permanen di basis data server ${targetUrl} dan kemudian ditampilkan kembali ke pengguna lain tanpa sanitasi. Ini merupakan bentuk XSS yang paling berbahaya karena dapat menginfeksi siapa pun yang melihat halaman tersebut.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan formulir penyimpanan data yang disisipkan payload JavaScript';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan eksekusi otomatis skrip JavaScript saat halaman diakses kembali';
      return `Pada ${cap1}, penguji menyisipkan payload skrip JavaScript berbahaya ke dalam kolom data tersimpan pada halaman ${targetUrl} (${path}). Pengujian ini dilakukan untuk mengetahui apakah input pengguna disanitasi secara ketat sebelum disimpan ke dalam basis data aplikasi. Selanjutnya, pada ${cap2}, ketika halaman tersebut dibuka kembali oleh pengguna lain atau akun pengelola, sistem merender data tersebut tanpa sanitasi sehingga skrip tereksekusi secara otomatis di latar belakang peramban korban. Kondisi tersebut membuktikan adanya celah Stored Cross-Site Scripting (Persistent XSS) yang berisiko tinggi terhadap kompromi akun massal dan manipulasi data aplikasi.`;
    },
    impact: (appName) =>
      `Kerentanan XSS (Cross-Site Scripting) Stored. Kondisi ini memungkinkan eksekusi skrip berbahaya secara otomatis pada peramban setiap pengguna yang membuka halaman terdampak, sehingga berpotensi menyebabkan kompromi akun massal, pencurian data sensitif, dan modifikasi konten aplikasi ${appName}.`,
    recommendationsShort:
      'Membersihkan payload skrip yang sudah tersimpan di basis data serta menambahkan sanitasi input menggunakan pustaka tepercaya (misalnya DOMPurify) pada fitur yang terdampak.',
    recommendationsMedium:
      'Menerapkan context-aware output encoding saat merender seluruh data tersimpan, menambahkan atribut HttpOnly/Secure pada cookie sesi, serta menerapkan header Content Security Policy (CSP).',
    recommendationsLong:
      'Menerapkan standar Secure Coding menyeluruh, audit kode keamanan berkala, serta integrasi pengujian keamanan otomatis (SAST/DAST) pada pipeline pengembangan aplikasi.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan XSS (Cross-Site Scripting) Stored dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena input berbahaya disimpan di sisi server dan ditampilkan kembali kepada pengguna tanpa proses sanitasi maupun output encoding yang memadai. Kondisi tersebut memungkinkan skrip dieksekusi otomatis di peramban korban sehingga berisiko tinggi terhadap pengambilalihan akun massal. Disarankan agar pengelola aplikasi membersihkan payload tersimpan, menerapkan sanitasi dan Content Security Policy, serta melakukan pengujian keamanan berkala.`,
    recommendations: [
      'Membersihkan payload skrip yang sudah tersimpan di basis data serta menambahkan sanitasi input menggunakan pustaka tepercaya (misalnya DOMPurify) pada fitur yang terdampak.',
      'Menerapkan context-aware output encoding saat merender seluruh data tersimpan, menambahkan atribut HttpOnly/Secure pada cookie sesi, serta menerapkan header Content Security Policy (CSP).',
      'Menerapkan standar Secure Coding menyeluruh, audit kode keamanan berkala, serta integrasi pengujian keamanan otomatis (SAST/DAST) pada pipeline pengembangan aplikasi.'
    ]
  },

  'Sensitive Data Exposure': {
    name: 'Sensitive Data Exposure',
    category: 'Cryptographic Failures',
    owasp: 'A02:2025',
    defaultSeverity: 'HIGH',
    defaultPath: '/api/v1/users/export',
    techDescription: (appName, targetUrl, path) =>
      `Kerentanan Sensitive Data Exposure pada aplikasi ${targetUrl} terjadi ketika data sensitif seperti Nomor Induk Kependudukan (NIK), rekam medis, alamat surel, nomor telepon, atau token otentikasi dikirimkan atau disimpan tanpa enkripsi yang memadai, atau terekspos secara terbuka melalui respons API publik.`,
    pocNarrative: (appName, targetUrl, path, captions) => {
      const cap1 = captions[0] || 'Gambar 3.1.1 Tampilan respon permintaan jaringan pada Developer Tools';
      const cap2 = captions[1] || 'Gambar 3.1.2 Tampilan kebocoran data pribadi sensitif dalam format JSON';
      return `Pada ${cap1}, dilakukan peninjauan lalu lintas jaringan (network traffic inspection) pada aplikasi ${targetUrl} saat mengakses endpoint ${path} melalui peramban web. Pengujian ini bertujuan untuk mengidentifikasi apakah transmisi data telah menerapkan prinsip perlindungan data pribadi dan pembatasan informasi minimum. Selanjutnya, pada ${cap2}, analisis terhadap payload respon JSON menunjukkan adanya data pribadi sensitif (seperti NIK, nama lengkap, riwayat medis, dan token otorisasi) yang disajikan dalam bentuk plaintext tanpa proses enkripsi maupun penyamaran data (masking). Kondisi tersebut menunjukkan pelanggaran terhadap prinsip pelindungan data pribadi (UU PDP) yang dapat dimanfaatkan oleh pihak ketiga untuk pencurian identitas.`;
    },
    impact: (appName) =>
      `Kerentanan Sensitive Data Exposure. Kondisi ini memungkinkan pihak yang tidak berwenang memperoleh data pribadi maupun informasi sensitif pengguna tanpa perlindungan memadai. Hal tersebut berpotensi melanggar kepatuhan Undang-Undang Pelindungan Data Pribadi (UU PDP) serta menurunkan reputasi dan kredibilitas pengelola aplikasi ${appName}.`,
    recommendationsShort:
      'Membatasi dan memfilter field sensitif yang tidak diperlukan pada respons endpoint terdampak serta memastikan enkripsi TLS aktif pada seluruh komunikasi aplikasi.',
    recommendationsMedium:
      'Menerapkan Data Transfer Object (DTO) dan data masking pada informasi pribadi sensitif serta enkripsi kuat (AES-256) untuk penyimpanan data sensitif (at rest).',
    recommendationsLong:
      'Menerapkan tata kelola pelindungan data pribadi sesuai regulasi (UU PDP), audit keamanan dan klasifikasi data secara berkala, serta pemantauan akses data sensitif.',
    conclusionItem: (appName, targetUrl, path, severity) =>
      `Kerentanan Sensitive Data Exposure dengan tingkat risiko ${severity} ditemukan pada endpoint ${path} aplikasi ${appName} (${targetUrl}). Kerentanan ini terjadi karena informasi sensitif dikirimkan atau diekspos dalam respons aplikasi tanpa penyamaran maupun perlindungan enkripsi yang memadai. Kondisi tersebut berisiko mengakibatkan kebocoran data pribadi dan ketidakpatuhan terhadap ketentuan pelindungan data. Disarankan agar pengelola aplikasi segera membatasi paparan field sensitif, menerapkan data masking serta enkripsi, dan melakukan audit keamanan secara berkala.`,
    recommendations: [
      'Membatasi dan memfilter field sensitif yang tidak diperlukan pada respons endpoint terdampak serta memastikan enkripsi TLS aktif pada seluruh komunikasi aplikasi.',
      'Menerapkan Data Transfer Object (DTO) dan data masking pada informasi pribadi sensitif serta enkripsi kuat (AES-256) untuk penyimpanan data sensitif (at rest).',
      'Menerapkan tata kelola pelindungan data pribadi sesuai regulasi (UU PDP), audit keamanan dan klasifikasi data secara berkala, serta pemantauan akses data sensitif.'
    ]
  }
};

export const SAMPLE_ASPAK_REPORT = {
  meta: {
    docNumber: '62A.NR.102026',
    docTitle: '62. Notifikasi Report - Aplikasi Aspak',
    appName: 'Aplikasi Aspak',
    targetUrl: 'aspak.kemkes.go.id',
    reportDate: '01 Oktober 2026',
    tlp: 'TLP : AMBER' as const,
    instansi: 'Tim Tanggap Insiden Siber (CSIRT) dan Pelindungan Data Pribadi (PDP) - Kementerian Kesehatan',
    signerRole: 'Ketua Tim Kerja Penyelenggaraan Layanan Tim Tanggap Insiden Siber (CSIRT) dan Pelindungan Data Pribadi (PDP),',
    signerName: 'Istiqomah, SS, MKM',
    signaturePlaceholder: '${ttd_pengirim}',
    reportSource: DEFAULT_REPORT_SOURCE,
    executiveSummary: `Terdeteksi adanya beberapa potensi kerentanan yaitu **Directory Listing** pada aplikasi Aspak (**aspak.kemkes.go.id**).\n\nKerentanan Directory Listing terjadi ketika web server mengizinkan penjelajahan daftar file dan direktori secara terbuka sehingga berpotensi mengekspos dokumen internal maupun file cadangan kepada pihak yang tidak berwenang.`,
    overallImpact: `Kerentanan Directory Listing menyebabkan penyerang dapat melihat informasi file yang ada dalam sebuah direktori/folder. Hal ini dapat menjadi sangat fatal jika di dalam folder tersebut terdapat file seperti file upload, backup config, atau file sensitif lainnya di dalam direktori tersebut.`,
    conclusion: `Berdasarkan hasil validasi keamanan yang telah dilakukan terhadap aplikasi Aspak (**aspak.kemkes.go.id**), teridentifikasi Kerentanan **Directory Listing**.`
  },
  vulnerabilities: [
    {
      id: 'vuln-aspak-1',
      name: 'Directory Listing',
      path: '/files',
      severity: 'MEDIUM' as const,
      owasp: 'A02:2025',
      status: 'OPEN' as const,
      techDescription: `Kerentanan Directory Listing pada aplikasi aspak.kemkes.go.id memungkinkan siapa saja untuk melihat daftar file dan direktori yang tersedia. Hal ini berpotensi mengekspos file sensitif seperti file backup dan file lain yang dapat dimanfaatkan oleh penyerang untuk mendapatkan akses tidak sah atau informasi berharga tentang sistem.`,
      pocNarrative: `Pada Gambar 3.1.1, dilakukan pengujian terhadap web server aplikasi aspak.kemkes.go.id dengan mengakses path direktori /files secara langsung melalui peramban web. Pengujian ini dilakukan untuk mengetahui apakah web server menerapkan mekanisme proteksi akses direktori atau mengizinkan pengindeksan direktori secara terbuka. Berdasarkan hasil pengujian pada Gambar 3.1.1, web server menampilkan halaman 'Index of /files' secara publik lengkap dengan daftar file internal seperti Parent Directory dan dokumen file internal (daftar_akd.pdf) beserta informasi tanggal modifikasi serta ukuran file. Kondisi tersebut menunjukkan bahwa web server tidak menonaktifkan fitur directory indexing, sehingga pihak yang tidak berwenang dapat melihat struktur folder dan mengunduh berkas internal tanpa melalui proses autentikasi atau otorisasi semestinya.`,
      impact: `Kerentanan Directory Listing. Kondisi ini memungkinkan penyerang melihat informasi file yang ada dalam sebuah direktori atau folder pada aplikasi Aspak. Hal ini dapat menjadi sangat fatal jika di dalam folder tersebut terdapat berkas sensitif seperti file upload, backup config, atau dokumen internal lainnya.`,
      recommendationsShort:
        'Menonaktifkan fitur pengindeksan direktori (directory listing) pada konfigurasi web server (misalnya Options -Indexes pada Apache atau autoindex off; pada Nginx) serta menempatkan berkas indeks default kosong pada direktori publik.',
      recommendationsMedium:
        'Mengatur izin hak akses (file permission) untuk membatasi akses ke file sensitif serta memindahkan berkas internal atau file backup ke luar direktori document root publik.',
      recommendationsLong:
        'Menerapkan standar hardening konfigurasi web server secara konsisten dan melakukan evaluasi konfigurasi keamanan secara berkala pada seluruh lingkungan aplikasi.',
      conclusionItem:
        'Kerentanan Directory Listing dengan tingkat risiko MEDIUM ditemukan pada path /files aplikasi Aspak (aspak.kemkes.go.id). Kerentanan ini terjadi karena fitur directory indexing pada web server belum dinonaktifkan sehingga daftar file di dalam direktori dapat dilihat secara terbuka tanpa autentikasi. Kondisi tersebut berpotensi mengungkapkan struktur folder, dokumen internal, maupun berkas sensitif kepada pihak yang tidak berwenang. Disarankan agar pengelola aplikasi segera menonaktifkan directory listing pada konfigurasi web server dan melakukan evaluasi keamanan secara berkala.',
      recommendations: [
        'Menonaktifkan fitur pengindeksan direktori (directory listing) pada konfigurasi web server (misalnya Options -Indexes pada Apache atau autoindex off; pada Nginx) serta menempatkan berkas indeks default kosong pada direktori publik.',
        'Mengatur izin hak akses (file permission) untuk membatasi akses ke file sensitif serta memindahkan berkas internal atau file backup ke luar direktori document root publik.',
        'Menerapkan standar hardening konfigurasi web server secara konsisten dan melakukan evaluasi konfigurasi keamanan secara berkala pada seluruh lingkungan aplikasi.'
      ],
      images: [
        {
          id: 'img-aspak-1',
          dataUrl: '/sample-poc/aspak_poc.jpeg',
          caption: 'Gambar 3.1.1 Directory Listing pada path /files menampilkan Index of /files dan dokumen internal daftar_akd.pdf'
        }
      ]
    }
  ]
};
