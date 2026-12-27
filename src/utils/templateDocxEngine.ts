import JSZip from 'jszip';

export interface VulnImageItem {
  id: string;
  dataUrl: string; // base64 data url (data:image/png;base64,...)
  caption: string;
  description?: string;
  width?: number;
  height?: number;
}

export interface VulnerabilityItem {
  id: string;
  name: string;
  path: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  owasp: string;
  status: 'OPEN' | 'RESOLVED' | 'IN_PROGRESS';
  techDescription?: string;
  pocNarrative?: string;
  impact?: string;
  recommendations?: string[];
  recommendationsShort?: string;
  recommendationsMedium?: string;
  recommendationsLong?: string;
  conclusionItem?: string;
  images?: VulnImageItem[];
}

export interface VulnReportData {
  appName: string;
  targetUrl: string;
  docNumber: string;
  date: string;
  tlp: string;
  instansi: string;
  signerName: string;
  signerPosition: string;
  reportSource?: string;
  executiveSummary: string;
  overallImpact: string;
  conclusion: string;
  vulnerabilities: VulnerabilityItem[];
}

const DEFAULT_REPORT_SOURCE =
  'Berasal dari informasi kerentanan yang diterima melalui email Kemenkes CSIRT (csirt@kemkes.go.id)';

function escapeXml(str: string): string {
  if (!str) return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Converts stray HTML tags (like <br>, <br><br>, <b>, <strong>, <p>) returned by AI into clean markdown/newlines
 */
function sanitizeRichText(text: string): string {
  if (!text) return '';
  return text
    .replace(/\r\n/g, '\n')
    .replace(/<(?:b|strong)\b[^>]*>([\s\S]*?)<\/(?:b|strong)>/gi, '**$1**')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>\s*<p[^>]*>/gi, '\n\n')
    .replace(/<\/?(?:p|div|span|ul|ol|li)[^>]*>/gi, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function splitParagraphs(text: string): string[] {
  return sanitizeRichText(text)
    .split(/\n+/)
    .map(p => p.trim())
    .filter(Boolean);
}

/**
 * Extracts natural pixel dimensions directly from PNG, JPEG, GIF, or WebP bytes
 * so Word images keep their exact aspect ratio and sharp native proportions.
 */
function getImageDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (!bytes || bytes.length < 24) return null;

  // PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const width = view.getUint32(16, false);
    const height = view.getUint32(20, false);
    if (width > 0 && height > 0) return { width, height };
  }

  // GIF signature: GIF87a / GIF89a
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    const width = bytes[6] | (bytes[7] << 8);
    const height = bytes[8] | (bytes[9] << 8);
    if (width > 0 && height > 0) return { width, height };
  }

  // JPEG signature: FF D8
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 9 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset++;
        continue;
      }
      const marker = bytes[offset + 1];
      // Skip fill bytes
      if (marker === 0xff) {
        offset++;
        continue;
      }
      // Standalone markers without length
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9)) {
        offset += 2;
        continue;
      }
      if (offset + 4 >= bytes.length) break;
      const segLength = (bytes[offset + 2] << 8) | bytes[offset + 3];
      if (segLength < 2) break;
      // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf);
      if (isSof && offset + 9 <= bytes.length) {
        const height = (bytes[offset + 5] << 8) | bytes[offset + 6];
        const width = (bytes[offset + 7] << 8) | bytes[offset + 8];
        if (width > 0 && height > 0) return { width, height };
      }
      offset += 2 + segLength;
    }
  }

  // WebP signature: RIFF....WEBP
  if (
    bytes.length >= 30 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    const chunk = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
    if (chunk === 'VP8X' && bytes.length >= 30) {
      const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      if (width > 0 && height > 0) return { width, height };
    }
    if (chunk === 'VP8 ' && bytes.length >= 30) {
      const width = (bytes[26] | (bytes[27] << 8)) & 0x3fff;
      const height = (bytes[28] | (bytes[29] << 8)) & 0x3fff;
      if (width > 0 && height > 0) return { width, height };
    }
    if (chunk === 'VP8L' && bytes.length >= 25) {
      const b0 = bytes[21];
      const b1 = bytes[22];
      const b2 = bytes[23];
      const b3 = bytes[24];
      const width = 1 + (((b1 & 0x3f) << 8) | b0);
      const height = 1 + (((b3 & 0x0f) << 10) | (b2 << 2) | ((b1 & 0xc0) >> 6));
      if (width > 0 && height > 0) return { width, height };
    }
  }

  return null;
}

/**
 * Computes crisp Word display dimensions matching Sirs full content width (6.25 in = 600 px)
 * while strictly preserving the original aspect ratio and avoiding page overflow.
 */
function fitImageDimensions(
  naturalWidth: number,
  naturalHeight: number,
  maxWidthPx: number = 600,
  maxHeightPx: number = 560
): { widthPx: number; heightPx: number } {
  if (!naturalWidth || !naturalHeight) {
    return { widthPx: maxWidthPx, heightPx: Math.round((maxWidthPx * 9) / 16) };
  }
  const ratio = naturalWidth / naturalHeight;
  // Fit to content width if wider, or up to natural width if image is smaller than content width (keeps sharp)
  let widthPx = Math.min(naturalWidth, maxWidthPx);
  // Ensure decent readability on medium-sized screenshots while avoiding extreme upscaling
  if (naturalWidth >= 420 && naturalWidth < maxWidthPx) {
    widthPx = maxWidthPx;
  }
  let heightPx = widthPx / ratio;
  if (heightPx > maxHeightPx) {
    heightPx = maxHeightPx;
    widthPx = heightPx * ratio;
  }
  return {
    widthPx: Math.max(120, Math.round(widthPx)),
    heightPx: Math.max(60, Math.round(heightPx))
  };
}

function createRunsXml(text: string, options?: { bold?: boolean; size?: number; color?: string }): string {
  const size = options?.size || 22;
  const defaultBold = !!options?.bold;
  const colorTag = options?.color ? `<w:color w:val="${options.color}"/>` : '';

  if (text.includes('**')) {
    const parts = text.split(/(\*\*[^*]+\*\*)/g);
    let runsXml = '';
    for (const part of parts) {
      if (!part) continue;
      const isBold = part.startsWith('**') && part.endsWith('**');
      const cleanText = isBold ? part.slice(2, -2) : part;
      if (!cleanText) continue;
      const bTag = isBold || defaultBold ? '<w:b/><w:bCs/>' : '';
      runsXml += `<w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>${bTag}${colorTag}<w:sz w:val="${size}"/><w:szCs w:val="${size}"/></w:rPr><w:t xml:space="preserve">${escapeXml(cleanText)}</w:t></w:r>`;
    }
    return runsXml;
  }

  const boldTag = defaultBold ? '<w:b/><w:bCs/>' : '';
  return `<w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>${boldTag}${colorTag}<w:sz w:val="${size}"/><w:szCs w:val="${size}"/></w:rPr><w:t xml:space="preserve">${escapeXml(text)}</w:t></w:r>`;
}

/**
 * Creates standard justified paragraph matching 86. Notifikasi Report - Aplikasi Sirs.docx
 * (Arial 11pt, line spacing 276 = 1.15)
 */
function createPara(
  text: string,
  options?: {
    bold?: boolean;
    align?: 'left' | 'center' | 'both' | 'right';
    size?: number;
    color?: string;
    spacingBefore?: number;
    spacingAfter?: number;
    line?: number;
    indent?: number;
  }
): string {
  const align = options?.align || 'both';
  const size = options?.size || 22; // 11pt
  const spacingBefore = options?.spacingBefore ?? 0;
  const spacingAfter = options?.spacingAfter ?? 120;
  const line = options?.line ?? 276;
  const indTag = options?.indent !== undefined ? `<w:ind w:left="${options.indent}"/>` : '';
  const runsXml = createRunsXml(text, { bold: options?.bold, size, color: options?.color });

  return `<w:p><w:pPr><w:spacing w:before="${spacingBefore}" w:after="${spacingAfter}" w:line="${line}" w:lineRule="auto"/>${indTag}<w:jc w:val="${align}"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="${size}"/><w:szCs w:val="${size}"/></w:rPr></w:pPr>${runsXml}</w:p>`;
}

/**
 * Creates the official Kemenkes CSIRT ribbon header (Grey background #B2B2B2 with bold white text)
 */
function createRibbonHeader(title: string, bookmarkId?: number, ilvl: number = 0, sectionNumber?: string): string {
  const bmStart = bookmarkId ? `<w:bookmarkStart w:id="${bookmarkId}" w:name="_Toc${bookmarkId}"/>` : '';
  const bmEnd = bookmarkId ? `<w:bookmarkEnd w:id="${bookmarkId}"/>` : '';
  const outlineLvl = ilvl === 0 ? 1 : 2;

  let displayTitle = title;
  if (sectionNumber && !displayTitle.startsWith(sectionNumber)) {
    displayTitle = `${sectionNumber} ${displayTitle}`;
  }

  return `<w:p><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="B2B2B2"/><w:spacing w:before="140" w:after="100" w:line="320" w:lineRule="auto"/><w:ind w:left="0" w:firstLine="0" w:hanging="0"/><w:jc w:val="left"/><w:outlineLvl w:val="${outlineLvl}"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:color w:val="FFFFFF" w:themeColor="background1"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr>${bmStart}<w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:color w:val="FFFFFF" w:themeColor="background1"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t xml:space="preserve">${escapeXml(displayTitle)}</w:t></w:r>${bmEnd}</w:p>`;
}

/**
 * Creates a numbered list paragraph using a dedicated numId so each section restarts cleanly at 1.
 */
function createNumberedListItem(
  text: string,
  numId: number,
  options?: { bold?: boolean; spacingBefore?: number; spacingAfter?: number; line?: number; left?: number; hanging?: number }
): string {
  const spacingBefore = options?.spacingBefore ?? 0;
  const spacingAfter = options?.spacingAfter ?? 0;
  const line = options?.line ?? 276;
  const left = options?.left ?? 709;
  const hanging = options?.hanging ?? 360;
  const runsXml = createRunsXml(text, { bold: options?.bold, size: 22 });

  return `<w:p><w:pPr><w:pStyle w:val="ListParagraph"/><w:numPr><w:ilvl w:val="0"/><w:numId w:val="${numId}"/></w:numPr><w:spacing w:before="${spacingBefore}" w:after="${spacingAfter}" w:line="${line}" w:lineRule="auto"/><w:ind w:left="${left}" w:hanging="${hanging}"/><w:jc w:val="both"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr>${runsXml}</w:p>`;
}

/**
 * Creates a fresh decimal abstractNumId + allocator for independent <w:num> instances in word/numbering.xml
 */
function createNumberingAllocator(numberingXml: string): {
  allocateNumId: () => number;
  getUpdatedXml: () => string;
} {
  const absMatches = [...numberingXml.matchAll(/<w:abstractNum\s+w:abstractNumId="(\d+)"/g)];
  const numMatches = [...numberingXml.matchAll(/<w:num\s+w:numId="(\d+)"/g)];
  let maxAbsId = 0;
  for (const m of absMatches) {
    const val = parseInt(m[1], 10);
    if (!isNaN(val) && val > maxAbsId) maxAbsId = val;
  }
  let maxNumId = 0;
  for (const m of numMatches) {
    const val = parseInt(m[1], 10);
    if (!isNaN(val) && val > maxNumId) maxNumId = val;
  }

  const customAbsId = maxAbsId + 1;
  const customAbsXml = `<w:abstractNum w:abstractNumId="${customAbsId}"><w:multiLevelType w:val="singleLevel"/><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="709" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:lvl></w:abstractNum>`;

  const addedNums: string[] = [];
  let updated = numberingXml;

  const firstNumIdx = updated.indexOf('<w:num ');
  if (firstNumIdx !== -1) {
    updated = updated.slice(0, firstNumIdx) + customAbsXml + updated.slice(firstNumIdx);
  } else {
    const endIdx = updated.lastIndexOf('</w:numbering>');
    if (endIdx !== -1) {
      updated = updated.slice(0, endIdx) + customAbsXml + updated.slice(endIdx);
    }
  }

  return {
    allocateNumId: () => {
      maxNumId += 1;
      const curId = maxNumId;
      addedNums.push(
        `<w:num w:numId="${curId}"><w:abstractNumId w:val="${customAbsId}"/><w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride></w:num>`
      );
      return curId;
    },
    getUpdatedXml: () => {
      if (addedNums.length === 0) return updated;
      const endIdx = updated.lastIndexOf('</w:numbering>');
      if (endIdx === -1) return updated;
      return updated.slice(0, endIdx) + addedNums.join('') + updated.slice(endIdx);
    }
  };
}

/**
 * Creates the official CSIRT right-aligned signer block (indented at 5670 dxa)
 */
function createSignerBlock(role: string, placeholder: string, name: string): string {
  let xml = '';
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t xml:space="preserve">${escapeXml(role)}</w:t></w:r></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/></w:pPr></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/></w:pPr></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:color w:val="595959"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:color w:val="595959"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t xml:space="preserve">${escapeXml(placeholder)}</w:t></w:r></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/></w:pPr></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/></w:pPr></w:p>`;
  xml += `<w:p><w:pPr><w:spacing w:line="276" w:lineRule="auto"/><w:ind w:left="5670"/><w:jc w:val="both"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t xml:space="preserve">${escapeXml(name)}</w:t></w:r></w:p>`;
  return xml;
}

/**
 * Creates table matching Section 2 of 86. Notifikasi Report - Aplikasi Sirs.docx
 */
function createVulnTable(vulnerabilities: VulnerabilityItem[]): string {
  const colWidths = [567, 2100, 2100, 1450, 1280, 983]; // Total: 8480 dxa

  const headerCells = [
    { title: 'No', width: colWidths[0] },
    { title: 'Kerentanan', width: colWidths[1] },
    { title: 'Path/Endpoint', width: colWidths[2] },
    { title: 'Risiko', width: colWidths[3] },
    { title: 'OWASP', width: colWidths[4] },
    { title: 'Status', width: colWidths[5] }
  ];

  let headerXml = '<w:tr><w:trPr><w:tblHeader/><w:trHeight w:val="280"/></w:trPr>';
  for (const h of headerCells) {
    headerXml += `<w:tc><w:tcPr><w:tcW w:w="${h.width}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="AEAAAA" w:themeFill="background2" w:themeFillShade="BF"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t>${escapeXml(h.title)}</w:t></w:r></w:p></w:tc>`;
  }
  headerXml += '</w:tr>';

  let rowsXml = '';
  vulnerabilities.forEach((v, idx) => {
    rowsXml += `<w:tr><w:trPr><w:trHeight w:val="240"/></w:trPr>`;

    // Col 1: No
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[0]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t>${idx + 1}.</w:t></w:r></w:p></w:tc>`;

    // Col 2: Kerentanan
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[1]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="left"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>${escapeXml(v.name)}</w:t></w:r></w:p></w:tc>`;

    // Col 3: Path/Endpoint
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[2]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr><w:t>${escapeXml(v.path || '/')}</w:t></w:r></w:p></w:tc>`;

    // Col 4: Risiko (Bold black)
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[3]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>${escapeXml(v.severity)}</w:t></w:r></w:p></w:tc>`;

    // Col 5: OWASP
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[4]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>${escapeXml(v.owasp || 'A00:2025')}</w:t></w:r></w:p></w:tc>`;

    // Col 6: Status
    rowsXml += `<w:tc><w:tcPr><w:tcW w:w="${colWidths[5]}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:jc w:val="center"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t>${escapeXml(v.status || 'OPEN')}</w:t></w:r></w:p></w:tc>`;

    rowsXml += `</w:tr>`;
  });

  return `<w:tbl><w:tblPr><w:tblW w:w="8480" w:type="dxa"/><w:jc w:val="center"/><w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:left w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:right w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="auto"/></w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="70" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid><w:gridCol w:w="${colWidths[0]}"/><w:gridCol w:w="${colWidths[1]}"/><w:gridCol w:w="${colWidths[2]}"/><w:gridCol w:w="${colWidths[3]}"/><w:gridCol w:w="${colWidths[4]}"/><w:gridCol w:w="${colWidths[5]}"/></w:tblGrid>${headerXml}${rowsXml}</w:tbl>`;
}

/**
 * Helper to retrieve image bytes from base64 dataUrl, local filesystem, or fetch
 */
async function getImageBytes(urlOrData: string): Promise<Uint8Array | null> {
  if (!urlOrData) return null;
  if (urlOrData.startsWith('data:')) {
    const base64Data = urlOrData.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, '');
    const binaryStr =
      typeof atob === 'function' ? atob(base64Data) : Buffer.from(base64Data, 'base64').toString('binary');
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) {
      bytes[i] = binaryStr.charCodeAt(i);
    }
    return bytes;
  }
  if (typeof process !== 'undefined' && process.cwd) {
    try {
      const fs = await import('fs');
      const path = await import('path');
      const cleanRel = urlOrData.replace(/^\//, '');
      const candidatePaths = [
        path.resolve(process.cwd(), 'public', cleanRel),
        path.resolve(process.cwd(), 'dist', cleanRel),
        path.resolve(process.cwd(), cleanRel)
      ];
      for (const p of candidatePaths) {
        if (fs.existsSync(p)) {
          const buf = fs.readFileSync(p);
          return new Uint8Array(buf);
        }
      }
    } catch {
      // ignore
    }
  }
  if (typeof fetch === 'function') {
    try {
      const resp = await fetch(urlOrData);
      if (resp.ok) {
        const ab = await resp.arrayBuffer();
        return new Uint8Array(ab);
      }
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * Creates inline drawing for screenshot with sharp aspect-ratio-preserved sizing and caption
 */
function createScreenshotDrawing(
  rId: string,
  docPrId: number,
  caption: string,
  widthPx: number,
  heightPx: number
): string {
  const widthEmu = Math.round(widthPx * 9525);
  const heightEmu = Math.round(heightPx * 9525);

  const drawingXml = `<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="100" w:after="60"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="${widthEmu}" cy="${heightEmu}"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="${docPrId}" name="Screenshot ${docPrId}"/><wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr><a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="${docPrId}" name=""/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="${rId}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${widthEmu}" cy="${heightEmu}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`;

  const captionXml = `<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="0" w:after="140"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="20"/><w:szCs w:val="20"/><w:color w:val="333333"/></w:rPr><w:t xml:space="preserve">${escapeXml(caption)}</w:t></w:r></w:p>`;

  return drawingXml + captionXml;
}

function buildTocItemXml(numLabel: string, title: string, anchor: string, pageNum: string = '2'): string {
  return `<w:p><w:pPr><w:pStyle w:val="TOC2"/><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9062"/></w:tabs><w:ind w:left="220"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:hyperlink w:anchor="${anchor}" w:history="1"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/></w:rPr><w:t xml:space="preserve">${escapeXml(`${numLabel} ${title}`)}</w:t></w:r><w:r><w:tab/><w:fldChar w:fldCharType="begin"/><w:instrText xml:space="preserve"> PAGEREF ${anchor} \\h </w:instrText><w:fldChar w:fldCharType="separate"/><w:t>${escapeXml(pageNum)}</w:t><w:fldChar w:fldCharType="end"/></w:r></w:hyperlink></w:p>`;
}

/**
 * Builds dynamic Table of Contents entries XML matching the 7-section format
 */
function buildTocEntriesXml(vulnerabilities: VulnerabilityItem[]): string {
  let xml = '';

  xml += `<w:p><w:pPr><w:pStyle w:val="TOC1"/><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9062"/></w:tabs><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/></w:rPr><w:instrText xml:space="preserve"> TOC \\o "1-3" \\h \\z \\u </w:instrText></w:r><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/></w:rPr><w:fldChar w:fldCharType="separate"/></w:r><w:hyperlink w:anchor="_Toc1" w:history="1"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/></w:rPr><w:t>Notifikasi Kerentanan</w:t></w:r><w:r><w:tab/><w:fldChar w:fldCharType="begin"/><w:instrText xml:space="preserve"> PAGEREF _Toc1 \\h </w:instrText><w:fldChar w:fldCharType="separate"/><w:t>2</w:t><w:fldChar w:fldCharType="end"/></w:r></w:hyperlink></w:p>`;

  xml += buildTocItemXml('1.', 'Ringkasan Eksekutif', '_Toc2', '2');
  xml += buildTocItemXml('2.', 'Kerentanan', '_Toc3', '2');
  xml += buildTocItemXml('3.', 'PoC', '_Toc4', '3');

  vulnerabilities.forEach((v, idx) => {
    const subNum = `3.${idx + 1}.`;
    const bmId = 40 + idx;
    const estPage = String(3 + Math.floor(idx / 2));
    xml += `<w:p><w:pPr><w:pStyle w:val="TOC3"/><w:tabs><w:tab w:val="left" w:pos="1200"/><w:tab w:val="right" w:leader="dot" w:pos="9062"/></w:tabs><w:ind w:left="520"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:hyperlink w:anchor="_Toc${bmId}" w:history="1"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/></w:rPr><w:t>${escapeXml(subNum)}</w:t></w:r><w:r><w:rPr><w:b/><w:bCs/></w:rPr><w:tab/></w:r><w:r><w:rPr><w:rStyle w:val="Hyperlink"/><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/></w:rPr><w:t>${escapeXml(v.name)}</w:t></w:r><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b w:val="0"/><w:bCs w:val="0"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:tab/><w:fldChar w:fldCharType="begin"/><w:instrText xml:space="preserve"> PAGEREF _Toc${bmId} \\h </w:instrText><w:fldChar w:fldCharType="separate"/><w:t>${estPage}</w:t><w:fldChar w:fldCharType="end"/></w:r></w:hyperlink></w:p>`;
  });

  const tailStartPage = 3 + Math.ceil(vulnerabilities.length / 2);
  xml += buildTocItemXml('4.', 'Dampak', '_Toc5', String(tailStartPage));
  xml += buildTocItemXml('5.', 'Rekomendasi', '_Toc6', String(tailStartPage + 1));
  xml += buildTocItemXml('6.', 'Kesimpulan', '_Toc7', String(tailStartPage + 2));
  xml += buildTocItemXml('7.', 'Sumber Laporan', '_Toc8', String(tailStartPage + 2));

  xml += `<w:p><w:pPr><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:bCs/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p>`;

  return xml;
}

/**
 * Helper to resolve short/medium/long recommendations for a vulnerability with backward compatibility
 */
function resolveTermRecommendations(v: VulnerabilityItem): {
  short: string;
  medium: string;
  long: string;
} {
  const legacy = (v.recommendations || [])
    .map(r => sanitizeRichText(r).replace(/^\d+[\.\)\-]\s*/, '').trim())
    .filter(Boolean);
  const shortRec =
    sanitizeRichText(v.recommendationsShort || '') ||
    legacy[0] ||
    `Melakukan perbaikan segera dan membatasi akses sementara pada endpoint ${v.path || '/'} untuk mencegah eksploitasi kerentanan ${v.name}.`;
  const mediumRec =
    sanitizeRichText(v.recommendationsMedium || '') ||
    legacy[1] ||
    `Menerapkan perbaikan menyeluruh pada validasi input, otorisasi, serta konfigurasi keamanan terkait temuan ${v.name}.`;
  const longRec =
    sanitizeRichText(v.recommendationsLong || '') ||
    (legacy.length > 2 ? legacy.slice(2).join(' ') : '') ||
    `Menerapkan standar Secure Coding serta melakukan audit keamanan kode dan pengujian keamanan aplikasi secara berkala.`;

  return {
    short: shortRec.replace(/^\d+[\.\)\-]\s*/, '').trim(),
    medium: mediumRec.replace(/^\d+[\.\)\-]\s*/, '').trim(),
    long: longRec.replace(/^\d+[\.\)\-]\s*/, '').trim()
  };
}

/**
 * Helper to join vulnerability names cleanly in Indonesian ("A", "A dan B", "A, B, dan C")
 */
function joinIndonesianList(items: string[]): string {
  const clean = items.map(s => s.trim()).filter(Boolean);
  if (clean.length === 0) return '';
  if (clean.length === 1) return clean[0];
  if (clean.length === 2) return `${clean[0]} dan ${clean[1]}`;
  return `${clean.slice(0, -1).join(', ')} dan ${clean[clean.length - 1]}`;
}

/**
 * Auto-bold exact vulnerability names inside a paragraph without double-wrapping existing **...**
 */
function boldVulnNames(text: string, vulnNames: string[]): string {
  let result = text;
  const sorted = [...vulnNames].filter(Boolean).sort((a, b) => b.length - a.length);
  for (const name of sorted) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Skip matches already inside **...**
    result = result.replace(new RegExp(`(\\*\\*[^*]*\\*\\*)|(${escaped})`, 'gi'), (m, alreadyBold, plain) => {
      if (alreadyBold) return alreadyBold;
      return `**${plain}**`;
    });
  }
  return result;
}

/**
 * Main generator: transforms Template Notifikasi Report (1).docx into a complete official Kemenkes CSIRT report
 */
export async function generateOfficialDocxFromTemplate(
  baseTemplateBuffer: ArrayBuffer | Uint8Array,
  data: VulnReportData
): Promise<Uint8Array> {
  const zip = await JSZip.loadAsync(baseTemplateBuffer);

  let docXml = await zip.file('word/document.xml')!.async('text');
  let relsXml = await zip.file('word/_rels/document.xml.rels')!.async('text');
  let headerXml = zip.file('word/header1.xml') ? await zip.file('word/header1.xml')!.async('text') : '';
  const numberingXmlRaw = zip.file('word/numbering.xml')
    ? await zip.file('word/numbering.xml')!.async('text')
    : '';
  const numberingAlloc = numberingXmlRaw ? createNumberingAllocator(numberingXmlRaw) : null;

  // 1. UPDATE COVER PAGE (4 text boxes: Date, DocNum, AppName, TLP)
  const rawData: any = data || {};
  const metaObj = rawData.meta || {};
  const vulnerabilities: VulnerabilityItem[] = Array.isArray(rawData.vulnerabilities) ? rawData.vulnerabilities : [];
  const appName = rawData.appName || metaObj.appName || 'Aplikasi Target';
  const appDisplayName = appName.startsWith('Aplikasi ') ? appName : `Aplikasi ${appName}`;
  const cleanTargetUrl = (rawData.targetUrl || metaObj.targetUrl || 'target.kemkes.go.id').replace(/[()]/g, '').trim();
  const targetDate = rawData.date || metaObj.reportDate || metaObj.date || '24 September 2026';
  const targetDocNum = rawData.docNumber || metaObj.docNumber || '86A.NR.122026';
  const targetTlp = rawData.tlp || metaObj.tlp || 'TLP : AMBER';
  const reportSource = sanitizeRichText(rawData.reportSource || metaObj.reportSource || '') || DEFAULT_REPORT_SOURCE;

  let txbxCount = 0;
  docXml = docXml.replace(/<wps:txbx>[\s\S]*?<\/wps:txbx>/g, (match) => {
    txbxCount++;
    if (txbxCount === 1) {
      return `<wps:txbx><w:txbxContent><w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr><w:t>${escapeXml(targetDate)}</w:t></w:r></w:p></w:txbxContent></wps:txbx>`;
    }
    if (txbxCount === 2) {
      return `<wps:txbx><w:txbxContent><w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="left"/><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr><w:t>${escapeXml(targetDocNum)}</w:t></w:r></w:p></w:txbxContent></wps:txbx>`;
    }
    if (txbxCount === 3) {
      return `<wps:txbx><w:txbxContent><w:p><w:pPr><w:spacing w:line="360" w:lineRule="auto"/><w:jc w:val="left"/><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/><w:bCs/><w:color w:val="4472C4" w:themeColor="accent1"/><w:sz w:val="48"/><w:szCs w:val="48"/><w14:shadow w14:blurRad="38100" w14:dist="19050" w14:dir="2700000" w14:sx="100000" w14:sy="100000" w14:kx="0" w14:ky="0" w14:algn="tl"><w14:schemeClr w14:val="dk1"><w14:alpha w14:val="60000"/></w14:schemeClr></w14:shadow><w14:textOutline w14:w="0" w14:cap="flat" w14:cmpd="sng" w14:algn="ctr"><w14:noFill/><w14:prstDash w14:val="solid"/><w14:round/></w14:textOutline></w:rPr><w:t>${escapeXml(appDisplayName)}</w:t></w:r></w:p></w:txbxContent></wps:txbx>`;
    }
    if (txbxCount === 4) {
      return `<wps:txbx><w:txbxContent><w:p><w:pPr><w:rPr><w:b/><w:color w:val="FFBF00"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="FFBF00"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr><w:t>${escapeXml(targetTlp)}</w:t></w:r></w:p></w:txbxContent></wps:txbx>`;
    }
    return match;
  });

  let vCount = 0;
  docXml = docXml.replace(/<v:textbox[\s\S]*?<\/v:textbox>/g, (match) => {
    vCount++;
    if (vCount === 1) {
      return `<v:textbox><w:txbxContent><w:p><w:pPr><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr><w:t>${escapeXml(targetDate)}</w:t></w:r></w:p></w:txbxContent></v:textbox>`;
    }
    if (vCount === 2) {
      return `<v:textbox><w:txbxContent><w:p><w:pPr><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr><w:t>${escapeXml(targetDocNum)}</w:t></w:r></w:p></w:txbxContent></v:textbox>`;
    }
    if (vCount === 3) {
      return `<v:textbox><w:txbxContent><w:p><w:pPr><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:color w:val="4472C4"/><w:sz w:val="48"/><w:szCs w:val="48"/></w:rPr><w:t>${escapeXml(appDisplayName)}</w:t></w:r></w:p></w:txbxContent></v:textbox>`;
    }
    if (vCount === 4) {
      return `<v:textbox><w:txbxContent><w:p><w:r><w:t>${escapeXml(targetTlp)}</w:t></w:r></w:p></w:txbxContent></v:textbox>`;
    }
    return match;
  });

  if (headerXml) {
    headerXml = headerXml.replace(/TLP : AMBER/g, escapeXml(targetTlp));
    zip.file('word/header1.xml', headerXml);
  }

  // 2. LOCATE & REPLACE TABLE OF CONTENTS (DAFTAR ISI)
  const tocStart = docXml.indexOf('Daftar Isi');
  if (tocStart === -1) {
    throw new Error('Could not find "Daftar Isi" section in template');
  }

  const tocHeadingP = docXml.lastIndexOf('<w:p', tocStart);
  const endOfTocHeadingP = docXml.indexOf('</w:p>', tocHeadingP) + 6;
  const sdtContentEnd = docXml.indexOf('</w:sdtContent>', endOfTocHeadingP);
  if (sdtContentEnd === -1) {
    throw new Error('Could not find </w:sdtContent> closing tag in template');
  }

  docXml = docXml.substring(0, endOfTocHeadingP) + buildTocEntriesXml(vulnerabilities) + docXml.substring(sdtContentEnd);

  const newPageBreakAfterToc = docXml.indexOf('w:type="page"', docXml.indexOf('Daftar Isi'));
  if (newPageBreakAfterToc === -1) {
    throw new Error('Could not locate page break after Daftar Isi in template');
  }
  const newEndOfTocP = docXml.indexOf('</w:p>', newPageBreakAfterToc) + 6;
  const newSectPrIdx = docXml.lastIndexOf('<w:sectPr');
  if (newEndOfTocP === -1 || newSectPrIdx === -1) {
    throw new Error('Could not locate body boundaries in template');
  }

  // 3. PREPARE RELATIONSHIPS & SCREENSHOTS
  let maxRId = 15;
  const rIdMatches = relsXml.match(/Id="rId(\d+)"/g) || [];
  for (const m of rIdMatches) {
    const num = parseInt(m.replace(/[^\d]/g, ''), 10);
    if (!isNaN(num) && num > maxRId) maxRId = num;
  }

  let nextDocPrId = 3000;
  const imageRelsToAdd: string[] = [];

  // 4. ASSEMBLE BODY XML (MATCHING 86. Notifikasi Report - Aplikasi Sirs.docx)
  let bodyXml = '';
  const vulnNames = vulnerabilities.map(v => v.name);
  const vulnListNames = joinIndonesianList(vulnNames);

  // Page 2 Document Header
  bodyXml += `<w:p><w:pPr><w:pStyle w:val="Heading1"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:color w:val="auto"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:pPr><w:bookmarkStart w:id="1" w:name="_Toc1"/><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:color w:val="auto"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr><w:lastRenderedPageBreak/><w:t>Notifikasi Kerentanan</w:t></w:r><w:bookmarkEnd w:id="1"/></w:p>`;
  bodyXml += `<w:p><w:pPr><w:spacing w:after="120"/><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr><w:t xml:space="preserve">${escapeXml(appDisplayName)}</w:t></w:r></w:p>`;

  // 1. Ringkasan Eksekutif
  bodyXml += createRibbonHeader('Ringkasan Eksekutif', 2, 0, '1.');
  const defaultExecSummary = [
    `Terdeteksi adanya beberapa potensi kerentanan yaitu **${vulnListNames}** pada ${appDisplayName.toLowerCase()} (${cleanTargetUrl}).`,
    ...vulnerabilities.map(v => {
      const desc = sanitizeRichText(v.techDescription || '');
      const shortRec = resolveTermRecommendations(v).short;
      if (desc) {
        const prefix = desc.toLowerCase().includes(v.name.toLowerCase()) ? desc : `Kerentanan **${v.name}** ${desc}`;
        return `${prefix} Disarankan agar pengelola aplikasi segera melakukan mitigasi, termasuk ${shortRec.charAt(0).toLowerCase() + shortRec.slice(1)}`;
      }
      return `Kerentanan **${v.name}** terjadi pada endpoint ${v.path || '/'} dengan tingkat risiko ${v.severity} (${v.owasp || 'OWASP'}). Kondisi ini berpotensi dimanfaatkan oleh pihak yang tidak berwenang untuk mengakses atau memanipulasi sistem maupun data internal. Disarankan agar pengelola aplikasi segera menerapkan perbaikan sesuai rekomendasi pada laporan ini.`;
    })
  ].join('\n\n');

  const rawExecParas = splitParagraphs(data.executiveSummary || '');
  const execParas = rawExecParas.length > 0 ? rawExecParas : splitParagraphs(defaultExecSummary);

  execParas.forEach((pText, idx) => {
    const formatted = boldVulnNames(pText, vulnNames);
    bodyXml += createPara(formatted, {
      spacingBefore: idx === 0 ? 80 : 0,
      spacingAfter: 160,
      line: 276
    });
  });

  // 2. Kerentanan
  bodyXml += createRibbonHeader('Kerentanan', 3, 0, '2.');
  bodyXml += createPara(
    `Berikut endpoint atau path ${appDisplayName} yang rentan terhadap ${vulnListNames}.`,
    { spacingAfter: 120, line: 276 }
  );
  bodyXml += createVulnTable(vulnerabilities);
  bodyXml += createPara('', { spacingAfter: 60, line: 200 });

  // 3. PoC
  bodyXml += createRibbonHeader('PoC', 4, 0, '3.');

  // All per-vulnerability root-cause paragraphs right under "3. PoC" before sub-ribbon 3.1.
  for (const v of vulnerabilities) {
    const descParas = splitParagraphs(v.techDescription || '');
    if (descParas.length === 0) continue;
    descParas.forEach((p, pIdx) => {
      let text = p;
      // Ensure the opening paragraph explicitly identifies the vulnerability by name (matching Sirs reference)
      if (pIdx === 0 && v.name && !text.toLowerCase().includes(v.name.toLowerCase())) {
        const lowerStart = text.charAt(0).toLowerCase() + text.slice(1);
        if (/^kerentanan\s+ini\b/i.test(text)) {
          text = text.replace(/^kerentanan\s+ini\b/i, `Kerentanan ${v.name}`);
        } else {
          text = `Kerentanan ${v.name}. ${text.charAt(0).toUpperCase() + lowerStart.slice(1)}`;
        }
      }
      bodyXml += createPara(text, { spacingBefore: 0, spacingAfter: 140, line: 276 });
    });
  }

  // Numbered sub-ribbons 3.1., 3.2., ... with sharp aspect-ratio-preserved screenshots + captions + validation narrative
  for (let vIdx = 0; vIdx < vulnerabilities.length; vIdx++) {
    const v = vulnerabilities[vIdx];
    const subNum = `3.${vIdx + 1}.`;
    const bmId = 40 + vIdx;

    bodyXml += createRibbonHeader(v.name, bmId, 1, subNum);

    const hasPerImageDescriptions = Boolean(v.images && v.images.some(img => (img.description || '').trim().length > 0));

    if (v.images && v.images.length > 0) {
      for (let imgIdx = 0; imgIdx < v.images.length; imgIdx++) {
        const img = v.images[imgIdx];
        try {
          const bytes = await getImageBytes(img.dataUrl);
          if (!bytes) {
            console.warn(`Could not resolve image bytes for: ${img.dataUrl}`);
            continue;
          }

          maxRId++;
          nextDocPrId++;
          const curRId = `rId${maxRId}`;
          const isJpg =
            img.dataUrl.includes('image/jpeg') ||
            img.dataUrl.includes('image/jpg') ||
            img.dataUrl.endsWith('.jpeg') ||
            img.dataUrl.endsWith('.jpg');
          const ext = isJpg ? 'jpeg' : 'png';
          const filename = `image_poc_${vIdx + 1}_${imgIdx + 1}.${ext}`;

          zip.file(`word/media/${filename}`, bytes);
          imageRelsToAdd.push(
            `<Relationship Id="${curRId}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/${filename}"/>`
          );

          // Always prefer real natural pixel dimensions parsed from image bytes so aspect ratio is never distorted
          const natural = getImageDimensions(bytes);
          const fitted = fitImageDimensions(
            natural?.width || img.width || 1280,
            natural?.height || img.height || 720,
            600,
            560
          );

          const figLabel = `Gambar 3.${vIdx + 1}.${imgIdx + 1}`;
          const lowerVName = (v.name || '').toLowerCase();
          let defaultCaption = `${figLabel} Tampilan respons aplikasi yang menunjukkan celah ${v.name}.`;
          if (lowerVName.includes('directory listing') || lowerVName.includes('indexing')) {
            defaultCaption = `${figLabel} Tampilan indeks direktori terbuka${v.path && v.path !== '/' ? ` pada ${v.path}` : ' pada web server'}.`;
          } else if (lowerVName.includes('error') && (lowerVName.includes('sql') || lowerVName.includes('database') || lowerVName.includes('db'))) {
            defaultCaption = `${figLabel} Tampilan Error Database pada aplikasi.`;
          } else if (lowerVName.includes('error') || lowerVName.includes('verbose') || lowerVName.includes('stack trace')) {
            defaultCaption = imgIdx === 0
              ? `${figLabel} Tampilan pesan error teknis yang terekspos pada aplikasi.`
              : `${figLabel} Tampilan detail error database dan struktur path server.`;
          } else if (lowerVName.includes('sql') || lowerVName.includes('injection')) {
            defaultCaption = `${figLabel} Tampilan hasil identifikasi kerentanan SQL Injection.`;
          } else if (lowerVName.includes('xss') || lowerVName.includes('cross-site')) {
            defaultCaption = `${figLabel} Tampilan hasil injeksi skrip XSS pada halaman aplikasi.`;
          } else if (lowerVName.includes('source code') || lowerVName.includes('github') || lowerVName.includes('repository')) {
            defaultCaption = `${figLabel} Tampilan repositori GitHub yang dapat diakses secara publik.`;
          } else if (lowerVName.includes('cookie')) {
            defaultCaption = `${figLabel} Tampilan konfigurasi atribut cookie sesi pada peramban.`;
          }
          const rawCap = (img.caption || '').trim();
          const isGenericCap = !rawCap || /tampilan\s+(?:pengujian\s+temuan|bukti\s+pengujian|temuan\s+poc)/i.test(rawCap);
          const capText = isGenericCap ? defaultCaption : rawCap;

          bodyXml += createScreenshotDrawing(curRId, nextDocPrId, capText, fitted.widthPx, fitted.heightPx);

          // Dedicated detailed description right underneath this specific screenshot (Labkesmas Makassar style)
          if (img.description && img.description.trim()) {
            splitParagraphs(img.description).forEach(descP => {
              const cleanedDesc = descP.replace(
                /(Gambar\s+\d+\.\d+(?:\.\d+)?)\s+Tampilan\s+(?:pengujian\s+temuan|bukti\s+pengujian|temuan\s+poc)[^.,;]*?(?=\s+(?:terlihat|dilakukan|menunjukkan|tampak|ditemukan|berhasil|ditampilkan)|[.,;]|$)/gi,
                '$1'
              );
              bodyXml += createPara(cleanedDesc, { spacingBefore: 0, spacingAfter: 160, line: 276 });
            });
          }
        } catch (err) {
          console.warn('Failed to embed screenshot image:', err);
        }
      }
    }

    // Only render the combined pocNarrative when no per-image descriptions exist (prevents duplication)
    if (!hasPerImageDescriptions) {
      splitParagraphs(v.pocNarrative || '').forEach(p => {
        const cleanedPoc = p.replace(
          /(Gambar\s+\d+\.\d+(?:\.\d+)?)\s+Tampilan\s+(?:pengujian\s+temuan|bukti\s+pengujian|temuan\s+poc)[^.,;]*?(?=\s+(?:terlihat|dilakukan|menunjukkan|tampak|ditemukan|berhasil|ditampilkan)|[.,;]|$)/gi,
          '$1'
        );
        bodyXml += createPara(cleanedPoc, { spacingBefore: 0, spacingAfter: 140, line: 276 });
      });
    }
  }

  // 4. Dampak (explicitly name each vulnerability matching 86. Notifikasi Report - Aplikasi Sirs.docx)
  bodyXml += createRibbonHeader('Dampak', 5, 0, '4.');
  const hasPerVulnImpact = vulnerabilities.some(v => sanitizeRichText(v.impact || '').length > 0);
  if (hasPerVulnImpact) {
    vulnerabilities.forEach(v => {
      const impParas = splitParagraphs(v.impact || '');
      if (impParas.length === 0) {
        bodyXml += createPara(
          `Kerentanan ${v.name}. Kondisi ini berpotensi mengganggu kerahasiaan (Confidentiality) maupun integritas (Integrity) data serta layanan pada ${appDisplayName}.`,
          { spacingBefore: 0, spacingAfter: 140, line: 276 }
        );
        return;
      }
      impParas.forEach((p, pIdx) => {
        let text = p;
        if (pIdx === 0 && v.name && !text.toLowerCase().includes(v.name.toLowerCase())) {
          text = `Kerentanan ${v.name}. ${text}`;
        }
        bodyXml += createPara(text, { spacingBefore: 0, spacingAfter: 140, line: 276 });
      });
    });
  } else {
    const overallImpact =
      sanitizeRichText(data.overallImpact || '') ||
      `Kerentanan yang teridentifikasi berpotensi membuka celah terhadap kerahasiaan (Confidentiality) dan integritas (Integrity) data pada ${appDisplayName}.`;
    splitParagraphs(overallImpact).forEach(p => {
      bodyXml += createPara(p, { spacingBefore: 0, spacingAfter: 140, line: 276 });
    });
  }

  // 5. Rekomendasi (NO bold, Multiple 1.15 line spacing = 276)
  bodyXml += createRibbonHeader('Rekomendasi', 6, 0, '5.');
  bodyXml += createPara('Berikut ini adalah beberapa saran dan rekomendasi yang dapat kami berikan.', {
    spacingBefore: 0,
    spacingAfter: 100,
    line: 276
  });

  vulnerabilities.forEach((v, vIdx) => {
    const recNumId = numberingAlloc ? numberingAlloc.allocateNumId() : 14 + vIdx;
    const terms = resolveTermRecommendations(v);

    bodyXml += createPara(`Kerentanan ${v.name}`, {
      bold: false,
      spacingBefore: vIdx === 0 ? 0 : 100,
      spacingAfter: 0,
      line: 276
    });

    const termList = [
      { label: 'Rekomendasi jangka pendek', detail: terms.short },
      { label: 'Rekomendasi jangka menengah', detail: terms.medium },
      { label: 'Rekomendasi jangka panjang', detail: terms.long }
    ];

    termList.forEach(item => {
      bodyXml += createNumberedListItem(item.label, recNumId, {
        bold: false,
        spacingBefore: 0,
        spacingAfter: 0,
        line: 276,
        left: 709,
        hanging: 360
      });
      bodyXml += createPara(item.detail, {
        bold: false,
        indent: 709,
        spacingBefore: 0,
        spacingAfter: 40,
        line: 276
      });
    });
  });

  // 6. Kesimpulan (numbered list with rich 4-sentence narrative items matching Sirs)
  bodyXml += createRibbonHeader('Kesimpulan', 7, 0, '6.');
  bodyXml += createPara('Berikut kesimpulan dari notifikasi kerentanan ini.', {
    spacingBefore: 0,
    spacingAfter: 80,
    line: 276
  });

  const concNumId = numberingAlloc ? numberingAlloc.allocateNumId() : 10;
  const rawConcParas = splitParagraphs(data.conclusion || '').filter(
    s => s && !/^berikut kesimpulan/i.test(s)
  );

  const conclusionItems: string[] = [];
  if (rawConcParas.length > 1) {
    rawConcParas.forEach(p => conclusionItems.push(p.replace(/^\d+[\.\)]\s*/, '').trim()));
  } else {
    const overallConc =
      rawConcParas[0] ||
      `Berdasarkan hasil validasi keamanan yang telah dilakukan terhadap ${appDisplayName} (${cleanTargetUrl}), teridentifikasi Kerentanan ${vulnListNames}.`;
    conclusionItems.push(overallConc.replace(/^\d+[\.\)]\s*/, '').trim());

    vulnerabilities.forEach(v => {
      const customItem = sanitizeRichText(v.conclusionItem || '').replace(/^\d+[\.\)]\s*/, '').trim();
      // Only use custom item if it's already prose; otherwise build a flowing Sirs-style paragraph
      const isTelegraphic = /\(Severity:\s*[^)]*Akar Masalah:/i.test(customItem);
      if (customItem && !isTelegraphic) {
        conclusionItems.push(customItem);
      } else {
        const terms = resolveTermRecommendations(v);
        const firstTech = splitParagraphs(v.techDescription || '')[0] || '';
        const firstImpact = splitParagraphs(v.impact || '')[0] || '';
        const cleanTech = firstTech
          ? firstTech.replace(/^Kerentanan\s+[^.]+\.\s*/i, '')
          : `terdapat kelemahan mekanisme keamanan pada path ${v.path || '/'}.`;
        const cleanImpact = firstImpact
          ? firstImpact.replace(/^Kerentanan\s+[^.]+\.\s*/i, '')
          : `berpotensi menimbulkan risiko terhadap keamanan data dan operasional aplikasi.`;
        conclusionItems.push(
          `Kerentanan ${v.name} dengan tingkat severity ${v.severity} pada path ${v.path || '/'} aplikasi ${cleanTargetUrl}. ${cleanTech} ${cleanImpact} Oleh karena itu, disarankan untuk segera menerapkan mitigasi seperti ${terms.short.charAt(0).toLowerCase() + terms.short.slice(1)}`
        );
      }
    });
  }

  conclusionItems.forEach(item => {
    bodyXml += createNumberedListItem(item, concNumId, {
      bold: false,
      spacingBefore: 0,
      spacingAfter: 120,
      line: 276,
      left: 709,
      hanging: 360
    });
  });

  // 7. Sumber Laporan
  bodyXml += createRibbonHeader('Sumber Laporan', 8, 0, '7.');
  bodyXml += createPara(reportSource, { spacingBefore: 0, spacingAfter: 160, line: 276 });

  // CSIRT Signer Block
  bodyXml += createPara('', { spacingAfter: 160, line: 240 });
  bodyXml += createSignerBlock(
    data.signerPosition ||
      'Ketua Tim Kerja Penyelenggaraan Layanan Tim Tanggap Insiden Siber (CSIRT) dan Pelindungan Data Pribadi (PDP),',
    '${ttd_pengirim}',
    data.signerName || 'Istiqomah, SS, MKM'
  );

  // 5. INJECT UPDATED NUMBERING XML
  if (numberingAlloc) {
    zip.file('word/numbering.xml', numberingAlloc.getUpdatedXml());
  }

  // 6. INJECT RELATIONSHIPS
  if (imageRelsToAdd.length > 0) {
    const endRelsIdx = relsXml.lastIndexOf('</Relationships>');
    if (endRelsIdx !== -1) {
      relsXml = relsXml.substring(0, endRelsIdx) + imageRelsToAdd.join('') + '</Relationships>';
      zip.file('word/_rels/document.xml.rels', relsXml);
    }
  }

  // 7. INJECT BODY INTO DOCUMENT XML
  const finalDocXml = docXml.substring(0, newEndOfTocP) + bodyXml + docXml.substring(newSectPrIdx);
  zip.file('word/document.xml', finalDocXml);

  // 8. UPDATE AND SANITIZE METADATA (docProps/core.xml & docProps/app.xml)
  const officialCreator = data.instansi
    ? `Tim Tanggap Insiden Siber (CSIRT) - ${data.instansi}`
    : 'Tim CSIRT Kementerian Kesehatan';
  const officialModifiedBy = data.signerName || 'CSIRT Kementerian Kesehatan';
  const nowIso = new Date().toISOString();

  if (zip.file('docProps/core.xml')) {
    let coreXml = await zip.file('docProps/core.xml')!.async('text');
    coreXml = coreXml
      .replace(/<dc:creator>[\s\S]*?<\/dc:creator>/, `<dc:creator>${escapeXml(officialCreator)}</dc:creator>`)
      .replace(/<cp:lastModifiedBy>[\s\S]*?<\/cp:lastModifiedBy>/, `<cp:lastModifiedBy>${escapeXml(officialModifiedBy)}</cp:lastModifiedBy>`)
      .replace(/<dc:title>[\s\S]*?<\/dc:title>/, `<dc:title>${escapeXml(`Laporan Notifikasi Kerentanan - ${appDisplayName}`)}</dc:title>`)
      .replace(/<dc:subject>[\s\S]*?<\/dc:subject>/, `<dc:subject>${escapeXml(`Notifikasi Kerentanan ${appDisplayName}`)}</dc:subject>`)
      .replace(/<dcterms:modified[\s\S]*?<\/dcterms:modified>/, `<dcterms:modified xsi:type="dcterms:W3CDTF">${nowIso}</dcterms:modified>`)
      .replace(/dinaoktavia26@outlook\.com/gi, escapeXml(officialCreator));
    zip.file('docProps/core.xml', coreXml);
  }

  if (zip.file('docProps/app.xml')) {
    let appXml = await zip.file('docProps/app.xml')!.async('text');
    const officialCompany = data.instansi || 'Kementerian Kesehatan RI';
    appXml = appXml.replace(/<Company>[\s\S]*?<\/Company>/, `<Company>${escapeXml(officialCompany)}</Company>`);
    zip.file('docProps/app.xml', appXml);
  }

  return await zip.generateAsync({
    type: 'uint8array',
    compression: 'DEFLATE',
    compressionOptions: { level: 6 }
  });
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 200);
}

/**
 * Browser download helper: Generates docx using the official template and triggers download
 */
export async function downloadOfficialDocx(data: VulnReportData): Promise<void> {
  const cleanAppName = (data.appName || 'Aplikasi').replace(/[^a-zA-Z0-9_\-\s]/g, '').trim().replace(/\s+/g, '_');
  const cleanDocNum = (data.docNumber || 'Notifikasi').replace(/[^a-zA-Z0-9_\-]/g, '_');
  const filename = `${cleanDocNum}_Notifikasi_Kerentanan_${cleanAppName}.docx`;

  try {
    const response = await fetch('/api/generate-vuln-docx', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });

    if (response.ok) {
      const blob = await response.blob();
      triggerBlobDownload(blob, filename);
      return;
    }
  } catch (serverErr) {
    console.warn('Server docx generation failed, falling back to client generation:', serverErr);
  }

  const templateResp = await fetch('/templates/template.docx');
  if (!templateResp.ok) {
    throw new Error('Template file not found at /templates/template.docx');
  }
  const arrayBuffer = await templateResp.arrayBuffer();
  const bytes = await generateOfficialDocxFromTemplate(arrayBuffer, data);
  const blob = new Blob([bytes as any], {
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  });
  triggerBlobDownload(blob, filename);
}
