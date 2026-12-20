import type { ProcessResult } from '../types';

interface AalDomainCount {
  domain: string;
  count: number;
}

interface AalPivotGroup {
  ip: string;
  subtotal: number;
  domains: AalDomainCount[];
}

/**
 * Single-pass RFC-4180 style CSV parser optimized for large files (10MB–50MB+) in the browser.
 * Strips UTF-8 BOM, supports quoted fields, escaped quotes (""), and embedded newlines.
 */
function parseCsvFast(raw: string): { headers: string[]; rows: Record<string, string>[] } {
  const content = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  const len = content.length;
  if (len === 0) return { headers: [], rows: [] };

  const parseNextRecord = (startPos: number): { fields: string[]; nextPos: number } => {
    const fields: string[] = [];
    let i = startPos;
    let fieldStart = i;
    let inQuotes = false;
    let hasEscapedQuote = false;

    while (i < len) {
      const code = content.charCodeAt(i);
      if (code === 34 /* " */) {
        if (inQuotes && i + 1 < len && content.charCodeAt(i + 1) === 34) {
          hasEscapedQuote = true;
          i += 2;
          continue;
        }
        inQuotes = !inQuotes;
        i++;
        continue;
      }

      if (!inQuotes) {
        if (code === 44 /* , */) {
          let val = content.slice(fieldStart, i).trim();
          if (val.length >= 2 && val.charCodeAt(0) === 34 && val.charCodeAt(val.length - 1) === 34) {
            val = val.slice(1, -1);
          }
          if (hasEscapedQuote) val = val.replace(/""/g, '"');
          fields.push(val);
          hasEscapedQuote = false;
          i++;
          fieldStart = i;
          continue;
        }
        if (code === 10 /* \n */ || code === 13 /* \r */) {
          let val = content.slice(fieldStart, i).trim();
          if (val.length >= 2 && val.charCodeAt(0) === 34 && val.charCodeAt(val.length - 1) === 34) {
            val = val.slice(1, -1);
          }
          if (hasEscapedQuote) val = val.replace(/""/g, '"');
          fields.push(val);
          if (code === 13 && i + 1 < len && content.charCodeAt(i + 1) === 10) {
            i += 2;
          } else {
            i++;
          }
          return { fields, nextPos: i };
        }
      }
      i++;
    }

    let val = content.slice(fieldStart, i).trim();
    if (val.length >= 2 && val.charCodeAt(0) === 34 && val.charCodeAt(val.length - 1) === 34) {
      val = val.slice(1, -1);
    }
    if (hasEscapedQuote) val = val.replace(/""/g, '"');
    fields.push(val);
    return { fields, nextPos: i };
  };

  let pos = 0;
  const headerRec = parseNextRecord(pos);
  pos = headerRec.nextPos;
  const headers = headerRec.fields.map((h) => h.trim().replace(/^"|"$/g, ''));
  const headerCount = headers.length;
  const rows: Record<string, string>[] = [];

  while (pos < len) {
    // Skip blank lines quickly
    const ch = content.charCodeAt(pos);
    if (ch === 10 || ch === 13) {
      pos++;
      continue;
    }

    const rec = parseNextRecord(pos);
    pos = rec.nextPos;

    if (rec.fields.length === 1 && rec.fields[0] === '') continue;

    const row: Record<string, string> = {};
    for (let c = 0; c < headerCount; c++) {
      row[headers[c]] = rec.fields[c] ?? '';
    }
    rows.push(row);
  }

  return { headers, rows };
}

async function buildAalExcelBlob(
  aalPivotData: AalPivotGroup[],
  headers: string[],
  parsedData: Record<string, string>[],
  totalCount: number,
  valueColName: string,
  rawSheetName: string
): Promise<Blob> {
  const ExcelJSModule = await import('exceljs');
  const ExcelJS = (ExcelJSModule as any).default || ExcelJSModule;
  const workbook = new ExcelJS.Workbook();
  workbook.creator = 'Cybersecurity Team';

  // ==========================================
  // SHEET 1: "Source IP Detected" (Pivot View with Outlines & AutoFilter)
  // ==========================================
  const pivotSheet = workbook.addWorksheet('Source IP Detected', {
    views: [{ showGridLines: true }],
    properties: {
      outlineProperties: {
        summaryBelow: false,
        summaryRight: false,
      },
    },
  });

  pivotSheet.addRow([]);
  pivotSheet.addRow([]);

  const headerRow = pivotSheet.addRow(['Row Labels', `Count of ${valueColName}`]);
  headerRow.height = 24;

  const pivotHeaderFill = {
    type: 'pattern',
    pattern: 'solid',
    fgColor: { argb: 'FFDCE6F1' },
  };
  const pivotHeaderFont = {
    bold: true,
    color: { argb: 'FF000000' },
    name: 'Calibri',
    size: 11,
  };
  const thinBorder = {
    top: { style: 'thin', color: { argb: 'FFD9D9D9' } },
    bottom: { style: 'thin', color: { argb: 'FFD9D9D9' } },
    left: { style: 'thin', color: { argb: 'FFD9D9D9' } },
    right: { style: 'thin', color: { argb: 'FFD9D9D9' } },
  };
  const doubleBottomBorder = {
    top: { style: 'thin', color: { argb: 'FFD9D9D9' } },
    bottom: { style: 'double', color: { argb: 'FF333333' } },
    left: { style: 'thin', color: { argb: 'FFD9D9D9' } },
    right: { style: 'thin', color: { argb: 'FFD9D9D9' } },
  };
  const ipFont = {
    bold: true,
    color: { argb: 'FF000000' },
    name: 'Calibri',
    size: 11,
  };
  const regularFont = {
    name: 'Calibri',
    size: 11,
    color: { argb: 'FF000000' },
  };
  const alignLeft = { horizontal: 'left', vertical: 'middle' };
  const alignLeftIndent = { horizontal: 'left', vertical: 'middle', indent: 2 };
  const alignRight = { horizontal: 'right', vertical: 'middle' };

  headerRow.getCell(1).fill = pivotHeaderFill;
  headerRow.getCell(1).font = pivotHeaderFont;
  headerRow.getCell(1).alignment = alignLeft;
  headerRow.getCell(1).border = thinBorder;

  headerRow.getCell(2).fill = pivotHeaderFill;
  headerRow.getCell(2).font = pivotHeaderFont;
  headerRow.getCell(2).alignment = alignRight;
  headerRow.getCell(2).border = thinBorder;

  let currentRowIdx = 3;

  for (const group of aalPivotData) {
    const ipRow = pivotSheet.addRow([group.ip, group.subtotal]);
    currentRowIdx++;
    ipRow.height = 20;
    ipRow.outlineLevel = 0;

    ipRow.getCell(1).font = ipFont;
    ipRow.getCell(1).alignment = alignLeft;
    ipRow.getCell(1).border = thinBorder;

    ipRow.getCell(2).font = ipFont;
    ipRow.getCell(2).alignment = alignRight;
    ipRow.getCell(2).border = thinBorder;
    ipRow.getCell(2).numFmt = '#,##0';

    for (const d of group.domains) {
      const domainRow = pivotSheet.addRow([d.domain, d.count]);
      currentRowIdx++;
      domainRow.height = 18;
      domainRow.outlineLevel = 1;
      domainRow.hidden = true;

      domainRow.getCell(1).font = regularFont;
      domainRow.getCell(1).alignment = alignLeftIndent;
      domainRow.getCell(1).border = thinBorder;

      domainRow.getCell(2).font = regularFont;
      domainRow.getCell(2).alignment = alignRight;
      domainRow.getCell(2).border = thinBorder;
      domainRow.getCell(2).numFmt = '#,##0';
    }
  }

  const totalRow = pivotSheet.addRow(['Grand Total', totalCount]);
  currentRowIdx++;
  totalRow.height = 22;
  totalRow.outlineLevel = 0;

  totalRow.getCell(1).fill = pivotHeaderFill;
  totalRow.getCell(1).font = pivotHeaderFont;
  totalRow.getCell(1).alignment = alignLeft;
  totalRow.getCell(1).border = doubleBottomBorder;

  totalRow.getCell(2).fill = pivotHeaderFill;
  totalRow.getCell(2).font = pivotHeaderFont;
  totalRow.getCell(2).alignment = alignRight;
  totalRow.getCell(2).border = doubleBottomBorder;
  totalRow.getCell(2).numFmt = '#,##0';

  pivotSheet.getColumn(1).width = 38;
  pivotSheet.getColumn(2).width = 24;

  pivotSheet.autoFilter = {
    from: { row: 3, column: 1 },
    to: { row: currentRowIdx, column: 2 },
  };

  // ==========================================
  // SHEET 2: Raw Log Data (Table Style Medium 7 Green)
  // ==========================================
  const rawSheet = workbook.addWorksheet(rawSheetName, {
    views: [{ showGridLines: true }],
  });

  if (parsedData.length > 0 && headers.length > 0) {
    const rawHeaderRow = rawSheet.addRow(headers);
    rawHeaderRow.height = 24;

    const rawHeaderFill = {
      type: 'pattern',
      pattern: 'solid',
      fgColor: { argb: 'FF76933C' },
    };
    const rawHeaderFont = {
      bold: true,
      color: { argb: 'FFFFFFFF' },
      name: 'Calibri',
      size: 11,
    };
    const altFillGreen = {
      type: 'pattern',
      pattern: 'solid',
      fgColor: { argb: 'FFE2EFDA' },
    };
    const altFillWhite = {
      type: 'pattern',
      pattern: 'solid',
      fgColor: { argb: 'FFFFFFFF' },
    };

    rawHeaderRow.eachCell((cell: any) => {
      cell.fill = rawHeaderFill;
      cell.font = rawHeaderFont;
      cell.alignment = alignLeft;
      cell.border = thinBorder;
    });

    // Shared cell-style objects reduce memory drastically on large CSVs (10MB+)
    const applyRowStyles = parsedData.length <= 25000;
    const maxCols = headers.length;
    const colWidths = headers.map((h) => h.length);
    const sampleLimit = Math.min(parsedData.length, 2000);

    for (let idx = 0; idx < parsedData.length; idx++) {
      const item = parsedData[idx];
      const rowValues = new Array(maxCols);
      for (let c = 0; c < maxCols; c++) {
        const val = item[headers[c]] ?? '';
        rowValues[c] = val;
        if (idx < sampleLimit && val.length > colWidths[c]) {
          colWidths[c] = val.length;
        }
      }

      const dataRow = rawSheet.addRow(rowValues);
      if (applyRowStyles) {
        dataRow.height = 18;
        const rowFill = idx % 2 === 1 ? altFillGreen : altFillWhite;
        for (let c = 1; c <= maxCols; c++) {
          const cell = dataRow.getCell(c);
          cell.fill = rowFill;
          cell.font = regularFont;
          cell.alignment = alignLeft;
          cell.border = thinBorder;
        }
      }
    }

    for (let c = 0; c < maxCols; c++) {
      rawSheet.getColumn(c + 1).width = Math.min(Math.max(colWidths[c] + 4, 12), 60);
    }

    rawSheet.autoFilter = {
      from: { row: 1, column: 1 },
      to: { row: parsedData.length + 1, column: maxCols },
    };
  }

  const buffer = await workbook.xlsx.writeBuffer();
  return new Blob([buffer], {
    type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  });
}

export async function processAalClientSide(options: {
  file: File | null;
  pasteText: string;
  instansi: string;
  shift: string;
}): Promise<ProcessResult> {
  const { file, pasteText, instansi, shift } = options;
  const processLog: string[] = [];

  processLog.push('⚡ Memproses file CSV AAL langsung di browser (melewati batas 4.5 MB Vercel)...');
  const rawContent = file ? await file.text() : pasteText;
  const originalName = file ? file.name : '';

  const { headers, rows: parsedData } = parseCsvFast(rawContent);
  processLog.push(`✅ Berhasil mengurai ${parsedData.length.toLocaleString('id-ID')} baris data CSV.`);

  // Convert ISO timestamps to WIB local format "M/D/YYYY h:mm:ss AM/PM"
  const wibFormatter = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Jakarta',
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    second: 'numeric',
    hour12: true,
  });

  const isoRegex = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
  for (let i = 0; i < parsedData.length; i++) {
    const row = parsedData[i];
    for (let c = 0; c < headers.length; c++) {
      const key = headers[c];
      const val = row[key];
      if (val && isoRegex.test(val)) {
        const dateObj = new Date(val);
        if (!Number.isNaN(dateObj.getTime())) {
          row[key] = wibFormatter.format(dateObj).replace(',', '');
        }
      }
    }
  }

  // Detect DGA vs Botnet
  const hasUrl = headers.some((k) => k.toLowerCase().trim() === 'url');
  const isDga = parsedData.length > 0 && (hasUrl || originalName.toLowerCase().includes('dga'));

  const ipKey = headers.find((k) => k.toLowerCase().replace(/[^a-z0-9]/g, '') === 'sourceip') || 'source.ip';
  const domainKey = isDga
    ? headers.find((k) => k.toLowerCase().trim() === 'url') || 'url'
    : headers.find((k) => k.toLowerCase().replace(/[^a-z0-9]/g, '') === 'botnetdomain') || 'botnetdomain';

  const groups: Record<string, Record<string, number>> = {};
  let totalCount = 0;

  for (let i = 0; i < parsedData.length; i++) {
    const row = parsedData[i];
    const ip = (row[ipKey] || '').trim();
    const domain = (row[domainKey] || '').trim();
    if (!ip || !domain) continue;

    if (!groups[ip]) {
      groups[ip] = {};
    }
    groups[ip][domain] = (groups[ip][domain] || 0) + 1;
    totalCount++;
  }

  processLog.push(`📊 Melakukan Pivot Table (Grouping by source.ip & ${isDga ? 'url' : 'botnetdomain'})...`);

  const sortedIps = Object.keys(groups).sort();
  const aalPivotData: AalPivotGroup[] = sortedIps.map((ip) => {
    const domainCounts = groups[ip];
    const domains = Object.entries(domainCounts)
      .map(([domain, count]) => ({ domain, count }))
      .sort((a, b) => a.domain.localeCompare(b.domain));
    const subtotal = domains.reduce((sum, item) => sum + item.count, 0);
    return { ip, subtotal, domains };
  });

  processLog.push(`📈 Pivot Table sukses dibentuk dengan ${sortedIps.length} Source IP unik.`);

  const excelFileName = file
    ? file.name.replace(/\.csv$/i, '') + '_Processed.xlsx'
    : `AAL_${isDga ? 'DGA' : 'Report'}_Shift_${shift}.xlsx`;

  const rawSheetName = isDga ? 'Raw Log DGA Connection' : 'Raw Log Botnet C&C';
  if (parsedData.length > 25000) {
    processLog.push(
      `ℹ️ Dataset besar (${parsedData.length.toLocaleString('id-ID')} baris): mode hemat memori diaktifkan untuk sheet Raw Data agar Excel tetap cepat dibuat.`
    );
  }

  const excelBlob = await buildAalExcelBlob(
    aalPivotData,
    headers,
    parsedData,
    totalCount,
    isDga ? 'url' : 'botnetdomain',
    rawSheetName
  );
  processLog.push(`📁 File Excel (.xlsx) sukses dibuat: ${excelFileName}`);

  // WhatsApp report text (mirrors server.ts including EDL note)
  const allDomains: string[] = [];
  for (const group of aalPivotData) {
    for (const d of group.domains) {
      if (d.domain) allDomains.push(d.domain.trim());
    }
  }

  let waText = '';
  if (isDga) {
    const rawSelectedDomain =
      allDomains.length > 0 ? allDomains[Math.floor(Math.random() * allDomains.length)] : 'wwup.cc';
    const cleanDomain = rawSelectedDomain.replace(/^(https?:\/\/)?(www\.)?/, '');
    const destUrl = rawSelectedDomain.startsWith('http') ? rawSelectedDomain : `https://${rawSelectedDomain}`;

    waText = `Subject: [SOC Report] URL belongs to an allowed category in policy (Allowed by Policy)

Dear Team,
Berikut kami lampirkan detail aktivitas akses ke domain berisiko tinggi (Newly Observed Domain) yang terdeteksi lolos (allowed) oleh Firewall.

Ringkasan Temuan:
* Event: URL belongs to an allowed category in policy
* Total Event: ${totalCount}
* Total Detected by Source IP: ${aalPivotData.length}
* Dest. URL: ${destUrl}
* Status: Allowed/Passthrough (Perlu penanganan segera)
* Periode : 8 Jam

Analisis Singkat: Trafik mengarah ke domain ${cleanDomain} yang baru saja didaftarkan/diamati. Pola nama domain yang acak mengindikasikan aktivitas Domain Generation Algorithm (DGA) yang umum digunakan malware untuk berkomunikasi dengan server Command & Control (C2).

Rekomendasi Tindakan:
* Block Domain: Segera tambahkan domain/IP tujuan ke dalam Blacklist Policy Firewall.
* Endpoint Check: Lakukan pemeriksaan pada host terdampak untuk memastikan tidak ada background process mencurigakan.
* Scan: Jalankan Full Scan EDR/AV pada endpoint.
* Validasi: Pastikan user tidak mengakses link dari sumber yang tidak dikenal.
* Memberikan edukasi kepada user / pengguna untuk tidak mengakses domain yang tidak dikenal.

Detail event lengkap terlampir pada file Excel.

Terima kasih.
Regards, SOC Neotech`;
  } else {
    const rawSelectedDomain =
      allDomains.length > 0 ? allDomains[Math.floor(Math.random() * allDomains.length)] : 'morphed.ru';

    const macKey = headers.find((k) => {
      const lowerK = k.toLowerCase().replace(/[^a-z0-9]/g, '');
      return (
        lowerK === 'mac' ||
        lowerK === 'macaddress' ||
        lowerK === 'sourcemac' ||
        lowerK === 'devicemac' ||
        lowerK === 'mac_address'
      );
    });
    let macAddress = '18:6f:2d:fa:82:68';
    if (macKey) {
      for (let i = 0; i < parsedData.length; i++) {
        const val = (parsedData[i][macKey] || '').trim();
        if (val) {
          macAddress = val;
          break;
        }
      }
    }

    waText = `Subject: [SOC Report] Domain was blocked by dns botnet C&C

Dear Team,

Note : Domain-domain yg terindikasi malicious sudah kami lakukan blocking by EDL.

Terdeteksi aktivitas anomali berupa komunikasi dari endpoint internal menuju server pengendali Botnet (Command & Control). Meskipun koneksi diblokir (redirect) oleh Firewall, perangkat terindikasi kuat telah terinfeksi / melakukan koneksi ke domain malicious.

Ringkasan Temuan:
* Event: Domain was blocked by dns botnet C&C
* Total Event: ${totalCount}
* Total Detected by Source IP: ${aalPivotData.length}
* Dest. URL: ${rawSelectedDomain}
* MAC Address: ${macAddress}
* Status Network: Blocked/Redirected
* Periode: 8 Jam

Analisis: Endpoint mencoba menghubungi domain yang diklasifikasikan sebagai Botnet C&C. Ini mengindikasikan adanya automated script/malware yang berjalan.

Rekomendasi Tindakan (SEGERA):
* Isolasi Host: Segera putuskan koneksi jaringan perangkat (Isolasi) untuk mencegah penyebaran lateral.
* Deep Scanning: Lakukan Full Scan menggunakan EDR/Antivirus terupdate.
* Investigasi Persistence: Periksa Task Scheduler, Startup Apps, dan Registry untuk menghapus script pemicu.
* Memberikan edukasi kepada user agar tidak mengakses domain atau situs yang tidak dikenal.

Detail lengkap terlampir pada file Excel.

Terima kasih.
Regards, SOC Neotech`;
  }

  const waFileName = isDga ? `wa_aal_dga_shift${shift}.txt` : `wa_aal_shift${shift}.txt`;
  processLog.push(`💬 WhatsApp report sukses dibuat: ${waFileName}`);

  return {
    success: true,
    message: isDga ? 'Proses file event DGA AAL selesai!' : 'Proses file event AAL selesai!',
    instansi,
    shift,
    processLog,
    resultFiles: [
      {
        name: excelFileName,
        path: excelFileName,
        downloadUrl: '',
        type: 'excel',
        blob: excelBlob,
      },
      {
        name: waFileName,
        path: waFileName,
        downloadUrl: '',
        type: 'wa',
        content: waText,
      },
    ],
    aalPivotData,
    aalRawData: parsedData,
    isDga,
  };
}
