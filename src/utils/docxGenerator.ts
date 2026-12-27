import {
  Document,
  Packer,
  Paragraph,
  TextRun,
  Table,
  TableRow,
  TableCell,
  HeadingLevel,
  AlignmentType,
  WidthType,
  BorderStyle,
  Header,
  Footer,
  PageNumber,
  ImageRun
} from 'docx';

export interface PoCImage {
  id: string;
  dataUrl: string; // base64 data URL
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
  notes?: string;
  images: PoCImage[];
  // AI-generated or custom narratives
  techDescription?: string;
  pocNarrative?: string;
  impact?: string;
  recommendations?: string[];
  recommendationsShort?: string;
  recommendationsMedium?: string;
  recommendationsLong?: string;
  conclusionItem?: string;
}

export interface ReportMeta {
  docNumber: string; // e.g. "58A.NR.092026"
  docTitle: string; // e.g. "58A. Notifikasi Report - Aplikasi SIHEPI"
  appName: string; // e.g. "Aplikasi SIHEPI"
  targetUrl: string; // e.g. "sihepi.kemkes.go.id"
  reportDate: string; // e.g. "21 September 2026"
  tlp: 'TLP : AMBER' | 'TLP : WHITE' | 'TLP : GREEN' | 'TLP : RED';
  instansi: string; // e.g. "Tim Tanggap Insiden Siber (CSIRT) dan Pelindungan Data Pribadi (PDP) - Kementerian Kesehatan"
  signerRole: string; // e.g. "Ketua Tim Kerja Penyelenggaraan Layanan Tim Tanggap Insiden Siber (CSIRT) dan Pelindungan Data Pribadi (PDP)"
  signerName: string; // e.g. "Istiqomah, SS, MKM"
  signaturePlaceholder: string; // default "${ttd_pengirim}"
  reportSource?: string;
  // Overall narratives
  executiveSummary?: string;
  overallImpact?: string;
  conclusion?: string;
}

// Convert base64 data URL or URL path to Uint8Array
async function resolveImageBytes(dataUrl: string): Promise<Uint8Array> {
  if (dataUrl.startsWith('http://') || dataUrl.startsWith('https://') || dataUrl.startsWith('/')) {
    const res = await fetch(dataUrl);
    const buf = await res.arrayBuffer();
    return new Uint8Array(buf);
  }
  const parts = dataUrl.split(',');
  const base64 = parts[1] || parts[0];
  const binaryString = atob(base64);
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

// Helper to determine TLP text color
function getTlpColor(tlp: string): string {
  if (tlp.includes('RED')) return 'C00000';
  if (tlp.includes('AMBER')) return 'D97706';
  if (tlp.includes('GREEN')) return '16A34A';
  return '475569'; // WHITE / default
}

// Helper to determine severity color
function getSeverityColor(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL': return 'C00000'; // Red
    case 'HIGH': return 'EA580C';     // Orange
    case 'MEDIUM': return 'CA8A04';   // Yellow/Amber
    case 'LOW': return '2563EB';      // Blue
    default: return '64748B';         // Gray
  }
}

export async function generateWordReport(
  meta: ReportMeta,
  vulnerabilities: VulnerabilityItem[]
): Promise<Blob> {
  const tlpHex = getTlpColor(meta.tlp);

  // 1. Header with TLP
  const header = new Header({
    children: [
      new Paragraph({
        alignment: AlignmentType.RIGHT,
        spacing: { after: 120 },
        children: [
          new TextRun({
            text: meta.tlp,
            bold: true,
            size: 20, // 10pt
            color: tlpHex,
            font: 'Arial'
          })
        ]
      })
    ]
  });

  // 2. Footer with Page Number
  const footer = new Footer({
    children: [
      new Paragraph({
        alignment: AlignmentType.RIGHT,
        spacing: { before: 120 },
        children: [
          new TextRun({
            children: [PageNumber.CURRENT],
            size: 18,
            font: 'Arial',
            color: '64748B'
          })
        ]
      })
    ]
  });

  const children: (Paragraph | Table)[] = [];

  // Title / Metadata Block
  children.push(
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { before: 200, after: 100 },
      children: [
        new TextRun({
          text: 'Notifikasi Kerentanan',
          bold: true,
          size: 32, // 16pt
          font: 'Arial',
          color: '1E293B'
        })
      ]
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 200 },
      children: [
        new TextRun({
          text: `${meta.appName} (${meta.targetUrl})`,
          bold: true,
          size: 26, // 13pt
          font: 'Arial',
          color: '2563EB'
        })
      ]
    }),
    new Paragraph({
      alignment: AlignmentType.CENTER,
      spacing: { after: 300 },
      children: [
        new TextRun({
          text: `Nomor: ${meta.docNumber}  |  Tanggal: ${meta.reportDate}`,
          italics: true,
          size: 20,
          font: 'Arial',
          color: '64748B'
        })
      ]
    })
  );

  // Daftar Isi
  children.push(
    new Paragraph({
      text: 'Daftar Isi',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 200, after: 120 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '1. Ringkasan Eksekutif', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '2. Kerentanan', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '3. PoC (Proof of Concept)', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    })
  );

  vulnerabilities.forEach((v, idx) => {
    children.push(
      new Paragraph({
        children: [
          new TextRun({ text: `    3.${idx + 1} ${v.name}`, font: 'Arial', size: 20, bold: true, color: '334155' })
        ],
        spacing: { after: 40 }
      })
    );
  });

  children.push(
    new Paragraph({
      children: [
        new TextRun({ text: '4. Dampak', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '5. Rekomendasi', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '6. Kesimpulan', font: 'Arial', size: 22 })
      ],
      spacing: { after: 60 }
    }),
    new Paragraph({
      children: [
        new TextRun({ text: '7. Sumber Laporan', font: 'Arial', size: 22 })
      ],
      spacing: { after: 200 }
    })
  );

  // 1. Ringkasan Eksekutif
  children.push(
    new Paragraph({
      text: '1. Ringkasan Eksekutif',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    })
  );

  const execSummaryText =
    meta.executiveSummary ||
    `Terdeteksi adanya beberapa potensi kerentanan yaitu ${vulnerabilities.map(v => v.name).join(' dan ')} pada aplikasi ${meta.appName} (${meta.targetUrl}). Temuan ini teridentifikasi selama pengujian keamanan sistem dan memerlukan penanganan serta mitigasi segera guna mencegah potensi eskalasi serangan atau kebocoran data.`;

  execSummaryText.split('\n\n').forEach(paragraphText => {
    if (paragraphText.trim()) {
      children.push(
        new Paragraph({
          children: [
            new TextRun({
              text: paragraphText.trim(),
              font: 'Arial',
              size: 22
            })
          ],
          alignment: AlignmentType.JUSTIFIED,
          spacing: { after: 0, line: 360 }
        })
      );
    }
  });

  // 2. Kerentanan
  children.push(
    new Paragraph({
      text: '2. Kerentanan',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    }),
    new Paragraph({
      children: [
        new TextRun({
          text: `Berikut endpoint atau path ${meta.appName} yang rentan terhadap ${vulnerabilities.map(v => v.name).join(' dan ')}.`,
          font: 'Arial',
          size: 22
        })
      ],
      alignment: AlignmentType.JUSTIFIED,
      spacing: { after: 0, line: 360 }
    })
  );

  // Tabel Kerentanan
  const tableRows: TableRow[] = [
    new TableRow({
      tableHeader: true,
      children: [
        new TableCell({
          width: { size: 6, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.CENTER,
              children: [new TextRun({ text: 'No', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        }),
        new TableCell({
          width: { size: 30, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.LEFT,
              children: [new TextRun({ text: 'Kerentanan', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        }),
        new TableCell({
          width: { size: 28, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.LEFT,
              children: [new TextRun({ text: 'Path / Endpoint', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        }),
        new TableCell({
          width: { size: 14, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.CENTER,
              children: [new TextRun({ text: 'Risiko', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        }),
        new TableCell({
          width: { size: 12, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.CENTER,
              children: [new TextRun({ text: 'OWASP', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        }),
        new TableCell({
          width: { size: 10, type: WidthType.PERCENTAGE },
          shading: { fill: '4472C4' },
          children: [
            new Paragraph({
              alignment: AlignmentType.CENTER,
              children: [new TextRun({ text: 'Status', bold: true, color: 'FFFFFF', font: 'Arial', size: 20 })]
            })
          ]
        })
      ]
    })
  ];

  vulnerabilities.forEach((v, i) => {
    const sevColor = getSeverityColor(v.severity);
    tableRows.push(
      new TableRow({
        children: [
          new TableCell({
            width: { size: 6, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [new TextRun({ text: `${i + 1}.`, font: 'Arial', size: 20 })]
              })
            ]
          }),
          new TableCell({
            width: { size: 30, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.LEFT,
                children: [new TextRun({ text: v.name, bold: true, font: 'Arial', size: 20 })]
              })
            ]
          }),
          new TableCell({
            width: { size: 28, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.LEFT,
                children: [new TextRun({ text: v.path, font: 'Courier New', size: 19 })]
              })
            ]
          }),
          new TableCell({
            width: { size: 14, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [new TextRun({ text: v.severity, bold: true, color: sevColor, font: 'Arial', size: 20 })]
              })
            ]
          }),
          new TableCell({
            width: { size: 12, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [new TextRun({ text: v.owasp || '-', font: 'Arial', size: 19 })]
              })
            ]
          }),
          new TableCell({
            width: { size: 10, type: WidthType.PERCENTAGE },
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [new TextRun({ text: v.status, bold: true, font: 'Arial', size: 19 })]
              })
            ]
          })
        ]
      })
    );
  });

  children.push(
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: tableRows
    })
  );

  // 3. PoC (Proof of Concept)
  children.push(
    new Paragraph({
      text: '3. PoC (Proof of Concept)',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 360, after: 160 }
    })
  );

  for (let idx = 0; idx < vulnerabilities.length; idx++) {
    const v = vulnerabilities[idx];
    const subNum = `3.${idx + 1}`;
    children.push(
      new Paragraph({
        text: `${subNum} ${v.name}`,
        heading: HeadingLevel.HEADING_2,
        spacing: { before: 240, after: 120 }
      })
    );

    // Deskripsi Teknis
    if (v.techDescription) {
      v.techDescription.split('\n\n').forEach(p => {
        if (p.trim()) {
          children.push(
            new Paragraph({
              children: [new TextRun({ text: p.trim(), font: 'Arial', size: 22 })],
              alignment: AlignmentType.JUSTIFIED,
              spacing: { after: 0, line: 360 }
            })
          );
        }
      });
    }

    // Embed Screenshot Images + optional per-image detailed description
    const hasPerImgDesc = Boolean(v.images && v.images.some(img => img.description?.trim()));
    if (v.images && v.images.length > 0) {
      for (let imgIdx = 0; imgIdx < v.images.length; imgIdx++) {
        const img = v.images[imgIdx];
        try {
          const imgBytes = await resolveImageBytes(img.dataUrl);
          const isJpg = img.dataUrl.includes('jpeg') || img.dataUrl.includes('jpg');
          const imgType: 'png' | 'jpg' = isJpg ? 'jpg' : 'png';
          children.push(
            new Paragraph({
              alignment: AlignmentType.CENTER,
              spacing: { before: 140, after: 80 },
              children: [
                new ImageRun({
                  type: imgType,
                  data: imgBytes,
                  transformation: {
                    width: img.width || 520,
                    height: img.height || 280
                  }
                })
              ]
            }),
            new Paragraph({
              alignment: AlignmentType.CENTER,
              spacing: { after: 140 },
              children: [
                new TextRun({
                  text: img.caption || `Gambar ${subNum}.${imgIdx + 1} Tampilan temuan PoC ${v.name}`,
                  size: 20,
                  font: 'Arial',
                  color: '333333'
                })
              ]
            })
          );
          if (img.description?.trim()) {
            img.description.split(/\n+/).forEach(p => {
              if (p.trim()) {
                children.push(
                  new Paragraph({
                    children: [new TextRun({ text: p.trim(), font: 'Arial', size: 22 })],
                    alignment: AlignmentType.JUSTIFIED,
                    spacing: { after: 160, line: 276 }
                  })
                );
              }
            });
          }
        } catch (e) {
          console.warn('Failed to embed image:', e);
        }
      }
    }

    // Narasi PoC (only when per-image descriptions aren't present)
    if (!hasPerImgDesc && v.pocNarrative) {
      v.pocNarrative.split('\n\n').forEach(p => {
        if (p.trim()) {
          children.push(
            new Paragraph({
              children: [new TextRun({ text: p.trim(), font: 'Arial', size: 22 })],
              alignment: AlignmentType.JUSTIFIED,
              spacing: { after: 140, line: 276 }
            })
          );
        }
      });
    }
  }

  // 4. Dampak
  children.push(
    new Paragraph({
      text: '4. Dampak',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    })
  );

  const impactParas: string[] = [];
  const perVulnImpacts = vulnerabilities.filter(v => v.impact?.trim());
  if (perVulnImpacts.length > 0) {
    perVulnImpacts.forEach(v => {
      const cleanImp = (v.impact || '').replace(/<br\s*\/?>/gi, '\n').trim();
      const prefixed = cleanImp.toLowerCase().includes(v.name.toLowerCase())
        ? cleanImp
        : `Kerentanan ${v.name}. ${cleanImp}`;
      prefixed.split(/\n+/).forEach(p => {
        if (p.trim()) impactParas.push(p.trim());
      });
    });
  } else {
    const fallbackImp =
      meta.overallImpact ||
      `Kerentanan yang teridentifikasi berpotensi membuka celah terhadap kerahasiaan (Confidentiality) dan integritas (Integrity) data pada aplikasi ${meta.appName}. Penyerang dapat memanfaatkan kelemahan ini untuk mengeksploitasi hak akses pengguna lain serta memperluas serangan ke infrastruktur internal.`;
    fallbackImp.replace(/<br\s*\/?>/gi, '\n').split(/\n+/).forEach(p => {
      if (p.trim()) impactParas.push(p.trim());
    });
  }

  impactParas.forEach(p => {
    children.push(
      new Paragraph({
        children: [new TextRun({ text: p, font: 'Arial', size: 22 })],
        alignment: AlignmentType.JUSTIFIED,
        spacing: { after: 140, line: 276 }
      })
    );
  });

  // 5. Rekomendasi
  children.push(
    new Paragraph({
      text: '5. Rekomendasi',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    }),
    new Paragraph({
      children: [
        new TextRun({
          text: 'Berikut ini adalah beberapa saran dan rekomendasi yang dapat kami berikan.',
          font: 'Arial',
          size: 22
        })
      ],
      spacing: { before: 0, after: 100, line: 276 }
    })
  );

  vulnerabilities.forEach((v, vIdx) => {
    children.push(
      new Paragraph({
        children: [
          new TextRun({
            text: `Kerentanan ${v.name}`,
            bold: false,
            font: 'Arial',
            size: 22,
            color: '000000'
          })
        ],
        spacing: { before: vIdx === 0 ? 0 : 100, after: 0, line: 276 }
      })
    );

    const legacyRecs = v.recommendations || [];
    const shortRec = v.recommendationsShort?.trim() || legacyRecs[0] || `Terapkan mitigasi sementara dan validasi keamanan ketat pada endpoint ${v.path}.`;
    const mediumRec = v.recommendationsMedium?.trim() || legacyRecs[1] || `Perbaiki logika aplikasi dan konfigurasi keamanan untuk menutup akar permasalahan ${v.name}.`;
    const longRec = v.recommendationsLong?.trim() || legacyRecs.slice(2).join(' ') || `Lakukan audit keamanan kode dan pengujian keamanan secara berkala dengan standar Secure Coding.`;

    const termBlocks = [
      { label: '1. Rekomendasi jangka pendek', text: shortRec },
      { label: '2. Rekomendasi jangka menengah', text: mediumRec },
      { label: '3. Rekomendasi jangka panjang', text: longRec }
    ];

    termBlocks.forEach(tb => {
      children.push(
        new Paragraph({
          children: [new TextRun({ text: tb.label, bold: false, font: 'Arial', size: 22 })],
          spacing: { before: 0, after: 0, line: 276 }
        }),
        new Paragraph({
          children: [new TextRun({ text: tb.text.replace(/^\d+[\.\)]\s*/, ''), font: 'Arial', size: 22 })],
          alignment: AlignmentType.JUSTIFIED,
          indent: { left: 709 },
          spacing: { before: 0, after: 40, line: 276 }
        })
      );
    });
  });

  // 6. Kesimpulan
  children.push(
    new Paragraph({
      text: '6. Kesimpulan',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    }),
    new Paragraph({
      children: [
        new TextRun({
          text: 'Berikut kesimpulan dari notifikasi kerentanan ini.',
          font: 'Arial',
          size: 22
        })
      ],
      spacing: { after: 100 }
    })
  );

  const conclusionItems: string[] = [];
  const rawConcParas = (meta.conclusion || '')
    .split('\n\n')
    .map(s => s.trim())
    .filter(s => s && !/^berikut kesimpulan/i.test(s));

  if (rawConcParas.length > 1) {
    conclusionItems.push(...rawConcParas.map(s => s.replace(/^\d+[\.\)]\s*/, '')));
  } else {
    const firstItem =
      rawConcParas[0] ||
      `Berdasarkan hasil validasi keamanan yang telah dilakukan terhadap aplikasi ${meta.appName} (${meta.targetUrl}), teridentifikasi kerentanan ${vulnerabilities.map(v => v.name).join(', ')}.`;
    conclusionItems.push(firstItem.replace(/^\d+[\.\)]\s*/, ''));
    vulnerabilities.forEach(v => {
      conclusionItems.push(
        v.conclusionItem?.trim() ||
          `Kerentanan ${v.name} dengan tingkat severity ${v.severity} pada path ${v.path} aplikasi ${meta.targetUrl}. Diperlukan perbaikan dan mitigasi sesuai rekomendasi untuk mencegah penyalahgunaan.`
      );
    });
  }

  conclusionItems.forEach((item, idx) => {
    children.push(
      new Paragraph({
        children: [
          new TextRun({
            text: `${idx + 1}. ${item}`,
            font: 'Arial',
            size: 22
          })
        ],
        alignment: AlignmentType.JUSTIFIED,
        spacing: { after: 100, line: 280 }
      })
    );
  });

  // 7. Sumber Laporan
  children.push(
    new Paragraph({
      text: '7. Sumber Laporan',
      heading: HeadingLevel.HEADING_1,
      spacing: { before: 300, after: 120 }
    }),
    new Paragraph({
      children: [
        new TextRun({
          text:
            meta.reportSource?.trim() ||
            'Berasal dari informasi kerentanan yang diterima melalui email Kemenkes CSIRT (csirt@kemkes.go.id)',
          font: 'Arial',
          size: 22
        })
      ],
      alignment: AlignmentType.JUSTIFIED,
      spacing: { after: 160, line: 280 }
    })
  );

  // Penutup & Tanda Tangan
  children.push(
    new Paragraph({
      spacing: { before: 400, after: 80 },
      children: [
        new TextRun({
          text: `${meta.signerRole},`,
          font: 'Arial',
          size: 22
        })
      ]
    }),
    new Paragraph({
      spacing: { before: 400, after: 400 },
      children: [
        new TextRun({
          text: meta.signaturePlaceholder || '${ttd_pengirim}',
          font: 'Arial',
          size: 20,
          color: '94A3B8'
        })
      ]
    }),
    new Paragraph({
      spacing: { after: 40 },
      children: [
        new TextRun({
          text: meta.signerName,
          bold: true,
          underline: {},
          font: 'Arial',
          size: 22
        })
      ]
    })
  );

  const doc = new Document({
    sections: [
      {
        properties: {
          page: {
            margin: {
              top: 1440, // 1 inch = 1440 twips
              right: 1440,
              bottom: 1440,
              left: 1440
            }
          }
        },
        headers: {
          default: header
        },
        footers: {
          default: footer
        },
        children
      }
    ]
  });

  return await Packer.toBlob(doc);
}
