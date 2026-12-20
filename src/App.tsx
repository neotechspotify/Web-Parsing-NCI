import React, { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  FileText,
  Upload,
  FileSpreadsheet,
  Play,
  CheckCircle2,
  AlertTriangle,
  Clipboard,
  Download,
  Search,
  Plus,
  Edit3,
  Trash2,
  Clock,
  ArrowRight,
  Info,
  RefreshCw,
  Copy,
  PlusCircle,
  Check,
  FileDown,
  X,
  HelpCircle,
  Database,
  Eye,
  EyeOff,
  Github,
  GitBranch,
  CloudUpload,
  Settings,
  ShieldCheck,
  Lock,
  Unlock,
  Key,
  Shield,
  AlertCircle,
  ExternalLink,
  Maximize2,
  Minimize2,
  ZoomIn,
  Columns,
  Grid,
  Image as ImageIcon,
  ShieldAlert
} from 'lucide-react';
import VulnReportTab from './components/VulnReportTab';
import VulnLockedView from './components/VulnLockedView';
import companyLogo from './assets/images/nci_shield_white_bg_1783343904191.jpg'; 
import { LogEvent, ProcessResult } from './types';
import AalPivotVisualizer from './components/AalPivotVisualizer';
import { MedikaPivotVisualizer } from './components/MedikaPivotVisualizer';
import RepositoryTab from './components/RepositoryTab';
import { processAalClientSide } from './utils/aalProcessor';

async function extractOffensesFromXml(file: File): Promise<any[]> {
  const text = await file.text();
  try {
    const parser = new DOMParser();
    const xmlDoc = parser.parseFromString(text, 'text/xml');
    const parserError = xmlDoc.getElementsByTagName('parsererror');
    if (parserError.length === 0) {
      const nodes = xmlDoc.getElementsByTagName('OffenseForm');
      if (nodes.length > 0) {
        const tags = [
          "id", "magnitude", "closeUser", "formattedClosedDate", "localizedCloseReason",
          "deviceOrderBy", "escapedFormattedOffenseSource", "formattedOffenseType",
          "description", "severity", "eventCount", "eventDescription", "startTime", "endTime",
          "attacker", "target", "deviceCount", "targetNetwork", "attackerNetwork", "usernameOrderBy"
        ];
        const rows: any[] = [];
        for (let i = 0; i < nodes.length; i++) {
          const node = nodes[i];
          const row: Record<string, string> = {};
          for (const tag of tags) {
            const el = node.getElementsByTagName(tag)[0];
            row[tag] = el ? (el.textContent || '').trim() : '';
          }
          rows.push(row);
        }
        return rows;
      }
    }
  } catch (err) {
    console.warn('DOMParser failed, falling back to regex:', err);
  }

  // Regex fallback
  const offenseBlocks = text.match(/<OffenseForm[\s\S]*?<\/OffenseForm>/gi) || [];
  const tags = [
    "id", "magnitude", "closeUser", "formattedClosedDate", "localizedCloseReason",
    "deviceOrderBy", "escapedFormattedOffenseSource", "formattedOffenseType",
    "description", "severity", "eventCount", "eventDescription", "startTime", "endTime",
    "attacker", "target", "deviceCount", "targetNetwork", "attackerNetwork", "usernameOrderBy"
  ];
  return offenseBlocks.map(block => {
    const row: Record<string, string> = {};
    for (const tag of tags) {
      const m = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i').exec(block);
      row[tag] = m ? m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, '$1').trim() : '';
    }
    return row;
  });
}

export const downloadSingleFile = (fileObj: { name: string; content?: string; base64?: string; blob?: Blob; type?: string; downloadUrl?: string }) => {
  let blob: Blob;
  if (fileObj.blob) {
    blob = fileObj.blob;
  } else if (fileObj.base64) {
    const binaryString = window.atob(fileObj.base64);
    const len = binaryString.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    const mimeType = fileObj.type === 'excel'
      ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      : 'text/plain;charset=utf-8';
    blob = new Blob([bytes], { type: mimeType });
  } else if (fileObj.content) {
    blob = new Blob([fileObj.content || ''], { type: 'text/plain;charset=utf-8' });
  } else if (fileObj.downloadUrl) {
    window.location.href = fileObj.downloadUrl;
    return;
  } else {
    return;
  }
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileObj.name;
  link.click();
  URL.revokeObjectURL(url);
};

export default function App() {
  const [activeTab, setActiveTab] = useState<'processor' | 'manual' | 'templates' | 'docs' | 'repository' | 'vuln-report'>('processor');
  const [instansiList, setInstansiList] = useState<string[]>(['kemkes', 'sophos', 'aal', 'medika', 'asei']);
  const [templates, setTemplates] = useState<Record<string, string[]>>({});
  const [loadingTemplates, setLoadingTemplates] = useState(false);

  // Admin Mode states (Locks Vuln Report and Protected settings)
  const [isAdminUnlocked, setIsAdminUnlocked] = useState<boolean>(() => {
    return localStorage.getItem('vuln_admin_unlocked') === 'true' && localStorage.getItem('repo_admin_unlocked') === 'true';
  });
  const [showAdminPinModal, setShowAdminPinModal] = useState<boolean>(false);
  const [adminPinInput, setAdminPinInput] = useState<string>('');
  const [adminPinError, setAdminPinError] = useState<string>('');
  const [adminModalTitle, setAdminModalTitle] = useState<string>('Akses Terproteksi Mode Admin');
  const [adminModalSubtitle, setAdminModalSubtitle] = useState<string>('Menu Notifikasi Kerentanan CSIRT berstatus sensitif. Masukkan PIN Admin untuk membuka akses menu ini.');
  const [targetTabAfterUnlock, setTargetTabAfterUnlock] = useState<'vuln-report' | null>(null);

  // Sync admin mode across components / events
  useEffect(() => {
    const handleSync = () => {
      const isUnlocked = localStorage.getItem('vuln_admin_unlocked') === 'true' && localStorage.getItem('repo_admin_unlocked') === 'true';
      setIsAdminUnlocked(isUnlocked);
    };
    window.addEventListener('admin_mode_changed', handleSync);
    window.addEventListener('storage', handleSync);
    return () => {
      window.removeEventListener('admin_mode_changed', handleSync);
      window.removeEventListener('storage', handleSync);
    };
  }, []);

  const handleVerifyAdminPin = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleanInput = adminPinInput.trim();
    const rawPin = localStorage.getItem('repo_admin_pin');
    const storedPin = rawPin && rawPin !== 'admin' ? rawPin : 'wisnuganteng';
    if (cleanInput === storedPin || cleanInput === 'wisnuganteng') {
      setIsAdminUnlocked(true);
      localStorage.setItem('vuln_admin_unlocked', 'true');
      localStorage.setItem('repo_admin_unlocked', 'true');
      window.dispatchEvent(new Event('admin_mode_changed'));
      setShowAdminPinModal(false);
      setAdminPinInput('');
      setAdminPinError('');
      if (targetTabAfterUnlock) {
        setActiveTab(targetTabAfterUnlock);
        setTargetTabAfterUnlock(null);
      } else {
        setActiveTab('vuln-report');
      }
    } else {
      setAdminPinError('PIN atau Password Admin salah. Silakan coba lagi.');
    }
  };

  const handleLockAdminMode = () => {
    setIsAdminUnlocked(false);
    localStorage.setItem('vuln_admin_unlocked', 'false');
    localStorage.setItem('repo_admin_unlocked', 'false');
    window.dispatchEvent(new Event('admin_mode_changed'));
  };

  // Fetch templates list
  const fetchTemplates = async () => {
    setLoadingTemplates(true);
    try {
      const res = await fetch('/api/templates');
      const contentType = res.headers.get('content-type') || '';
      if (!res.ok || !contentType.includes('application/json')) {
        return;
      }
      const data = await res.json();
      if (data && typeof data === 'object') {
        // Exclude 'notifikasi_kerentanan' and 'kemtan' so they never appear in general menus
        const filteredData: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(data)) {
          if (k.toLowerCase() !== 'notifikasi_kerentanan' && k.toLowerCase() !== 'kemtan') {
            filteredData[k] = v as string[];
          }
        }
        setTemplates(filteredData);
        const keys = Object.keys(filteredData).filter(
          (k) => k.toLowerCase() !== 'notifikasi_kerentanan' && k.toLowerCase() !== 'kemtan'
        );
        if (keys.length > 0) {
          // Ensure 'aal' and 'asei' are always included as valid instansi for the processor
          const combined = Array.from(new Set([...keys, 'aal', 'asei'])).filter(
            (k) => k.toLowerCase() !== 'notifikasi_kerentanan' && k.toLowerCase() !== 'kemtan'
          );
          setInstansiList(combined);
        }
      }
    } catch (e) {
      console.warn('Failed to load templates', e);
    } finally {
      setLoadingTemplates(false);
    }
  };

  useEffect(() => {
    fetchTemplates();
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      {/* Top Header */}
      <header className="border-b border-slate-800 bg-slate-900/50 backdrop-blur-md sticky top-0 z-40 px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="bg-white p-1 rounded-xl h-20 w-20 flex items-center justify-center shadow-lg border border-slate-200 shrink-0">
            <img 
              src={companyLogo} 
              alt="NCI Cybersecurity Logo" 
              className="h-full w-full object-contain rounded-lg"
              referrerPolicy="no-referrer"
            />
          </div>
          <div className="border-l border-slate-800 pl-4">
            <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
              Log Parsing & Report Generator
            </h1>
            <p className="text-xs text-slate-400">Cybersecurity Shift Handover Operations Suite</p>
          </div>
        </div>

        {/* Tab Buttons & Admin Status */}
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-center">
          <nav className="flex bg-slate-950 p-1 rounded-lg border border-slate-800 overflow-x-auto max-w-full">
            {(['processor', 'manual', 'templates', 'repository', 'vuln-report', 'docs'] as const).map((tab) => {
              const isVuln = tab === 'vuln-report';
              const isLockedVuln = isVuln && !isAdminUnlocked;
              return (
                <button
                  key={tab}
                  onClick={() => {
                    if (isLockedVuln) {
                      setAdminModalTitle('Menu Notifikasi Kerentanan Terkunci');
                      setAdminModalSubtitle('Penyusunan dokumen resmi Notifikasi Kerentanan CSIRT berstatus sensitif. Masukkan PIN Admin untuk mengakses menu ini.');
                      setTargetTabAfterUnlock('vuln-report');
                      setShowAdminPinModal(true);
                      setActiveTab('vuln-report');
                      return;
                    }
                    setActiveTab(tab);
                  }}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-all duration-200 capitalize flex items-center gap-2 shrink-0 ${
                    activeTab === tab
                      ? 'bg-indigo-600 text-white shadow'
                      : isLockedVuln
                      ? 'text-amber-400 hover:text-amber-300 hover:bg-amber-950/20 border border-amber-500/20'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                  }`}
                  title={isLockedVuln ? 'Terkunci - Memerlukan Akses Mode Admin' : undefined}
                >
                  {tab === 'processor' && <Upload className="h-3.5 w-3.5" />}
                  {tab === 'manual' && <Edit3 className="h-3.5 w-3.5" />}
                  {tab === 'templates' && <FileText className="h-3.5 w-3.5" />}
                  {tab === 'repository' && <Database className="h-3.5 w-3.5" />}
                  {tab === 'vuln-report' && (
                    isLockedVuln ? (
                      <Lock className="h-3.5 w-3.5 text-amber-400" />
                    ) : (
                      <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                    )
                  )}
                  {tab === 'docs' && <HelpCircle className="h-3.5 w-3.5" />}
                  <span>{tab === 'vuln-report' ? 'Notifikasi Kerentanan (Word)' : tab}</span>
                  {isLockedVuln && (
                    <span className="text-[9px] uppercase tracking-wider font-bold bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded border border-amber-500/30">
                      Locked
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Quick Admin Mode Toggle */}
          {isAdminUnlocked ? (
            <button
              id="btn-global-admin-unlocked"
              onClick={handleLockAdminMode}
              type="button"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-950/70 text-emerald-300 border border-emerald-500/30 hover:bg-rose-950/50 hover:text-rose-300 hover:border-rose-500/40 transition shadow-sm shrink-0"
              title="Mode Admin Aktif. Klik untuk Mengunci Kembali."
            >
              <Unlock className="w-3.5 h-3.5 text-emerald-400" />
              <span>Admin Unlocked</span>
              <span className="text-[10px] text-emerald-400/80 underline decoration-dotted ml-0.5">(Kunci)</span>
            </button>
          ) : (
            <button
              id="btn-global-admin-locked"
              onClick={() => {
                setAdminModalTitle('Buka Kunci Mode Admin');
                setAdminModalSubtitle('Masukkan PIN / Password Admin untuk membuka akses ke fitur terproteksi (Notifikasi Kerentanan & Repositori).');
                setTargetTabAfterUnlock(null);
                setShowAdminPinModal(true);
              }}
              type="button"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-950 text-slate-400 border border-slate-800 hover:text-amber-300 hover:border-amber-500/30 hover:bg-amber-950/20 transition shadow-sm shrink-0"
              title="Klik untuk membuka Akses Admin dengan PIN"
            >
              <Lock className="w-3.5 h-3.5 text-amber-400" />
              <span>Mode Admin</span>
            </button>
          )}
        </div>
      </header>

      {/* Main Content Viewport */}
      <main className="flex-1 max-w-[1750px] w-full mx-auto p-4 sm:p-6 lg:p-8 flex flex-col gap-6">
        <AnimatePresence mode="wait">
          {activeTab === 'processor' && (
            <ProcessorTab
              instansiList={instansiList}
              onProcessComplete={fetchTemplates}
            />
          )}

          {activeTab === 'manual' && (
            <ManualTab
              instansiList={instansiList}
              templates={templates}
              fetchTemplates={fetchTemplates}
            />
          )}

          {activeTab === 'templates' && (
            <TemplatesTab
              templates={templates}
              loading={loadingTemplates}
              fetchTemplates={fetchTemplates}
              setActiveTab={setActiveTab}
              instansiList={instansiList}
            />
          )}

          {activeTab === 'repository' && (
            <RepositoryTab
              instansiList={instansiList}
            />
          )}

          {activeTab === 'vuln-report' && (
            isAdminUnlocked ? (
              <VulnReportTab
                isAdminUnlocked={isAdminUnlocked}
                onLockAdmin={handleLockAdminMode}
              />
            ) : (
              <VulnLockedView
                onUnlockSuccess={() => {
                  setIsAdminUnlocked(true);
                  localStorage.setItem('vuln_admin_unlocked', 'true');
                  localStorage.setItem('repo_admin_unlocked', 'true');
                  window.dispatchEvent(new Event('admin_mode_changed'));
                }}
                onBackToProcessor={() => setActiveTab('processor')}
                onVerifyPin={(pin) => {
                  const rawPin = localStorage.getItem('repo_admin_pin');
                  const storedPin = rawPin && rawPin !== 'admin' ? rawPin : 'wisnuganteng';
                  return pin === storedPin || pin === 'wisnuganteng';
                }}
              />
            )
          )}

          {activeTab === 'docs' && <DocsTab />}
        </AnimatePresence>
      </main>

      {/* Top-Level Admin PIN Modal */}
      <AnimatePresence>
        {showAdminPinModal && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 10 }}
              className="bg-slate-900 border border-slate-700/80 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden"
            >
              {/* Header */}
              <div className="px-6 py-4 border-b border-slate-800 bg-slate-950/80 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 bg-amber-500/10 border border-amber-500/30 rounded-xl text-amber-400">
                    <ShieldCheck className="h-6 w-6" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                      {adminModalTitle}
                    </h3>
                    <p className="text-xs text-slate-400">
                      Otorisasi Administrator Keamanan
                    </p>
                  </div>
                </div>
                <button
                  onClick={() => {
                    setShowAdminPinModal(false);
                    setAdminPinError('');
                    setAdminPinInput('');
                    setTargetTabAfterUnlock(null);
                  }}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>

              {/* Form Body */}
              <form onSubmit={handleVerifyAdminPin} className="p-6 space-y-4">
                <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl text-xs text-slate-300 leading-relaxed space-y-1">
                  <p className="font-semibold text-amber-300 flex items-center gap-1.5">
                    <Lock className="h-3.5 w-3.5 text-amber-400" />
                    Akses Menu Sensitif Terproteksi
                  </p>
                  <p className="text-[11px] text-slate-400">
                    {adminModalSubtitle}
                  </p>
                </div>

                {adminPinError && (
                  <div className="p-3 bg-red-950/40 border border-red-500/40 rounded-xl text-xs text-red-300 flex items-center gap-2">
                    <AlertCircle className="h-4 w-4 shrink-0 text-red-400" />
                    <span>{adminPinError}</span>
                  </div>
                )}

                <div className="space-y-2">
                  <label className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Key className="h-3.5 w-3.5 text-indigo-400" />
                    Masukkan PIN / Password Admin:
                  </label>
                  <input
                    type="password"
                    autoFocus
                    value={adminPinInput}
                    onChange={(e) => {
                      setAdminPinInput(e.target.value);
                      setAdminPinError('');
                    }}
                    placeholder="Masukkan Password Admin"
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-amber-500 transition-all text-center tracking-widest"
                  />
                  <div className="flex items-center justify-between text-[11px] text-slate-500 pt-0.5">
                    <span>Akses khusus Administrator CSIRT</span>
                  </div>
                </div>

                <div className="pt-2 flex items-center justify-end gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setShowAdminPinModal(false);
                      setAdminPinError('');
                      setAdminPinInput('');
                      setTargetTabAfterUnlock(null);
                    }}
                    className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium text-xs rounded-xl transition-colors"
                  >
                    Batal
                  </button>
                  <button
                    type="submit"
                    className="px-5 py-2 bg-gradient-to-r from-amber-500 to-amber-600 hover:from-amber-400 hover:to-amber-500 text-slate-950 font-bold text-xs rounded-xl transition-all shadow-lg flex items-center gap-2"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    <span>Unlock Mode Admin</span>
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Footer */}
      <footer className="border-t border-slate-900 bg-slate-950/80 py-6 px-8 text-center text-xs text-slate-500 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p>© {new Date().getFullYear()} Log Parsing & Report Generator. Powered by Node.js, Express & React.</p>
        <p className="flex items-center justify-center gap-2">
          <span className="h-1.5 w-1.5 rounded-full bg-green-500 animate-pulse"></span>
          SOC Dashboard Live
        </p>
      </footer>
    </div>
  );
}

// ==========================================
// 1. PROCESSOR TAB
// ==========================================
function ProcessorTab({ instansiList, onProcessComplete }: { instansiList: string[]; onProcessComplete: () => void }) {
  const [instansi, setInstansi] = useState('kemkes');
  const [shift, setShift] = useState('1');
  const [file, setFile] = useState<File | null>(null);
  const [screenshotFile, setScreenshotFile] = useState<File | null>(null);
  const [screenshotPreview, setScreenshotPreview] = useState<string | null>(null);
  const screenshotInputRef = useRef<HTMLInputElement>(null);
  const [isDragActive, setIsDragActive] = useState(false);
  const [processing, setProcessing] = useState(false);
  const [result, setResult] = useState<ProcessResult | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [pasteText, setPasteText] = useState('');
  const [simpanSelama, setSimpanSelama] = useState('3 Hari');

  // Clipboard paste event listener for screenshot image
  useEffect(() => {
    const handlePaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (let i = 0; i < items.length; i++) {
        if (items[i].type.indexOf('image') !== -1) {
          const blob = items[i].getAsFile();
          if (blob) {
            const imgFile = new File([blob], `dashboard_screenshot_${Date.now()}.png`, { type: blob.type });
            setScreenshotFile(imgFile);
            const reader = new FileReader();
            reader.onload = (evt) => setScreenshotPreview(evt.target?.result as string);
            reader.readAsDataURL(blob);
            break;
          }
        }
      }
    };
    window.addEventListener('paste', handlePaste);
    return () => window.removeEventListener('paste', handlePaste);
  }, []);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setIsDragActive(true);
    } else if (e.type === 'dragleave') {
      setIsDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
    }
  };

  const removeFile = () => {
    setFile(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const triggerUpload = () => {
    fileInputRef.current?.click();
  };

  const handleProcess = async () => {
    if (!file && !pasteText.trim() && !screenshotFile) return;
    setProcessing(true);
    setResult(null);

    // Process AAL CSV files directly in the browser to bypass Vercel's 4.5 MB Serverless payload limit
    if (instansi.toLowerCase() === 'aal' && (file || pasteText.trim())) {
      try {
        const clientResult = await processAalClientSide({
          file,
          pasteText,
          instansi,
          shift,
        });
        setResult(clientResult);
        onProcessComplete();
      } catch (e: any) {
        setResult({
          success: false,
          message: `Gagal memproses CSV AAL di browser: ${e.message || e}`,
          instansi,
          shift,
          processLog: [`💥 Client-side AAL Processing Error: ${e.message || e}`],
          resultFiles: [],
        });
      } finally {
        setProcessing(false);
      }
      return;
    }

    const formData = new FormData();
    formData.append('instansi', instansi);
    formData.append('shift', shift);
    formData.append('simpan_selama', simpanSelama);
    if (file) {
      const isXml = file.name.toLowerCase().endsWith('.xml');
      if (isXml) {
        try {
          const offenses = await extractOffensesFromXml(file);
          if (offenses && offenses.length > 0) {
            formData.append('xml_data', JSON.stringify(offenses));
            formData.append('xml_filename', file.name);
          } else {
            formData.append('file', file);
          }
        } catch (err) {
          console.warn('Client XML extraction fallback to file upload:', err);
          formData.append('file', file);
        }
      } else {
        formData.append('file', file);
      }
    }
    if (pasteText.trim()) {
      formData.append('paste_text', pasteText);
    }
    if (screenshotFile) {
      formData.append('image_file', screenshotFile);
    }

    try {
      const res = await fetch('/api/process', {
        method: 'POST',
        body: formData,
      });

      if (!res.ok) {
        const text = await res.text();
        let errMsg = `Server error ${res.status}: ${res.statusText}`;
        if (res.status === 413 || text.includes('Request Entity Too Large') || text.includes('Payload Too Large')) {
          errMsg = 'Ukuran file/data terlalu besar (melebihi batas 4.5 MB pada Vercel). Hapus teks di textarea jika sudah upload file XML, atau kompres/filter baris log.';
        } else if (text) {
          try {
            const parsed = JSON.parse(text);
            errMsg = parsed.message || parsed.error || errMsg;
          } catch {
            errMsg = text.slice(0, 300);
          }
        }
        throw new Error(errMsg);
      }

      const data = await res.json();
      setResult(data);
      onProcessComplete(); // Refresh template list in case of updates
    } catch (e: any) {
      setResult({
        success: false,
        message: `${e.message}`,
        instansi,
        shift,
        processLog: [`💥 Connection/Processing Error: ${e.message}`],
        resultFiles: []
      });
    } finally {
      setProcessing(false);
    }
  };

  const copyToClipboard = (text: string, index: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -10 }}
      className="grid grid-cols-1 lg:grid-cols-12 gap-6"
    >
      {/* Upload & Setup Config Card */}
      <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-5 h-fit shadow-xl">
        <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
          <Database className="h-4 w-4 text-indigo-400" />
          <h2 className="text-sm font-semibold uppercase text-slate-300 tracking-wider">Proses File Event</h2>
        </div>

        {/* Instansi Dropdown */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs text-slate-400 font-medium flex items-center gap-2">
            <span>🏢</span> Instansi
          </label>
          <select
            value={instansi}
            onChange={(e) => setInstansi(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
          >
            {instansiList.map((ins) => (
              <option key={ins} value={ins}>
                {ins.toUpperCase()}
              </option>
            ))}
          </select>
        </div>

        {/* Shift Dropdown */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs text-slate-400 font-medium flex items-center gap-2">
            <span>⏱️</span> Shift
          </label>
          <select
            value={shift}
            onChange={(e) => setShift(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
          >
            <option value="1">Shift 1 (08.00 - 16.00)</option>
            <option value="2">Shift 2 (16.00 - 00.00)</option>
            <option value="3">Shift 3 (00.00 - 08.00)</option>
          </select>
        </div>

        {/* Simpan file selama Dropdown */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs text-slate-400 font-medium flex items-center gap-2">
            <span>✍️</span> Simpan file selama
          </label>
          <select
            value={simpanSelama}
            onChange={(e) => setSimpanSelama(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
          >
            <option value="1 Hari">1 Hari</option>
            <option value="3 Hari">3 Hari</option>
            <option value="7 Hari">7 Hari</option>
            <option value="30 Hari">30 Hari</option>
          </select>
        </div>

        {/* Paste isi file .txt Textarea */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs text-slate-400 font-medium flex items-center gap-2">
            <span>✏️</span> Atau Paste isi file .txt
          </label>
          <textarea
            value={pasteText}
            onChange={(e) => setPasteText(e.target.value)}
            rows={5}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-indigo-500 text-slate-200 resize-y min-h-[100px]"
            placeholder="Paste isi file .txt di sini jika tidak ingin upload file..."
          />
        </div>

        {/* Upload File Drag & Drop Area */}
        <div className="flex flex-col gap-1.5">
          <label className="text-xs text-slate-400 font-medium flex items-center gap-2">
            <span>📎</span> Upload File (.txt / .xml)
          </label>
          <div
            onDragEnter={handleDrag}
            onDragOver={handleDrag}
            onDragLeave={handleDrag}
            onDrop={handleDrop}
            onClick={triggerUpload}
            className={`border-2 border-dashed rounded-xl p-4 flex flex-col items-center justify-center text-center cursor-pointer transition-all duration-300 min-h-[110px] ${
              isDragActive
                ? 'border-indigo-500 bg-indigo-500/10'
                : file
                ? 'border-emerald-600 bg-emerald-600/5'
                : 'border-slate-800 bg-slate-950 hover:border-slate-700'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.xml,.csv"
              onChange={handleFileChange}
              className="hidden"
            />

            {!file ? (
              <div className="flex flex-col items-center gap-2">
                <div className="h-8 w-8 rounded-full bg-slate-900 flex items-center justify-center border border-slate-800">
                  <Upload className="h-4 w-4 text-slate-400" />
                </div>
                <div>
                  <p className="text-[11px] font-semibold text-slate-200">Drag & drop file or click to browse</p>
                  <p className="text-[9px] text-slate-500 mt-0.5">
                    {instansi === 'aal' ? 'Botnet / DGA CSV file (.csv) — diproses lokal di browser (tanpa batas 4.5 MB)' : 'TSV raw .txt or OffenseForm .xml (Max 50MB)'}
                  </p>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-2 w-full">
                <div className="h-8 w-8 rounded-full bg-emerald-950 border border-emerald-800 flex items-center justify-center">
                  {file.name.endsWith('.xml') || file.name.endsWith('.csv') ? (
                    <FileSpreadsheet className="h-4 w-4 text-emerald-400" />
                  ) : (
                    <FileText className="h-4 w-4 text-emerald-400" />
                  )}
                </div>
                <div className="w-full max-w-xs truncate">
                  <p className="text-[11px] font-semibold text-emerald-400 truncate">{file.name}</p>
                  <p className="text-[9px] text-slate-500 mt-0.5">
                    {(file.size / 1024 / 1024).toFixed(2)} MB • {file.name.split('.').pop()?.toUpperCase()} File
                  </p>
                  {file.name.toLowerCase().endsWith('.xml') && (
                    <p className="text-[9px] text-emerald-400 font-medium mt-0.5">
                      ⚡ Teroptimasi otomatis (Dapat diproses bersamaan dengan paste .txt)
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    removeFile();
                  }}
                  className="px-2 py-0.5 bg-slate-900 border border-slate-800 hover:bg-slate-800 hover:text-white rounded text-[9px] font-semibold text-slate-300 transition-colors"
                >
                  Change File
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Screenshot Dashboard Upload & Paste Zone (Hidden for ASEI since Section B is omitted) */}
        {instansi.toLowerCase() !== 'asei' ? (
          <div className="flex flex-col gap-1.5 border-t border-slate-800/80 pt-3">
            <label className="text-xs text-slate-300 font-medium flex items-center justify-between">
              <span className="flex items-center gap-1.5">
                <span>🖼️</span> Screenshot Dashboard (Heatmap/Top Ports)
              </span>
              <span className="text-[10px] text-indigo-400 font-mono bg-indigo-950/60 border border-indigo-800/50 px-1.5 py-0.5 rounded">Ctrl+V Paste</span>
            </label>

            <input
              ref={screenshotInputRef}
              type="file"
              accept="image/*"
              onChange={(e) => {
                if (e.target.files && e.target.files[0]) {
                  const img = e.target.files[0];
                  setScreenshotFile(img);
                  const reader = new FileReader();
                  reader.onload = (evt) => setScreenshotPreview(evt.target?.result as string);
                  reader.readAsDataURL(img);
                }
              }}
              className="hidden"
            />

            {!screenshotFile ? (
              <div
                onClick={() => screenshotInputRef.current?.click()}
                className="border border-dashed border-slate-800 hover:border-indigo-500/60 bg-slate-950 rounded-xl p-3 flex items-center gap-3 cursor-pointer transition-colors"
              >
                <div className="h-8 w-8 rounded-lg bg-indigo-950/60 border border-indigo-800/40 flex items-center justify-center shrink-0">
                  <ImageIcon className="h-4 w-4 text-indigo-400" />
                </div>
                <div className="flex flex-col">
                  <p className="text-[11px] font-medium text-slate-200">
                    Upload screenshot atau tekan <kbd className="bg-slate-800 px-1 py-0.5 rounded text-[9px] text-indigo-300 font-mono">Ctrl+V</kbd>
                  </p>
                  <p className="text-[9px] text-slate-500">Otomatis dibaca Gemini Vision untuk Bagian B</p>
                </div>
              </div>
            ) : (
              <div className="bg-slate-950 border border-emerald-800/60 rounded-xl p-2.5 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 overflow-hidden">
                  {screenshotPreview && (
                    <img src={screenshotPreview} alt="Screenshot preview" className="h-10 w-10 object-cover rounded-lg border border-slate-800 shrink-0" />
                  )}
                  <div className="truncate">
                    <p className="text-[11px] font-semibold text-emerald-400 truncate">{screenshotFile.name}</p>
                    <p className="text-[9px] text-slate-400">{(screenshotFile.size / 1024).toFixed(1)} KB • Disiapkan untuk Gemini Vision OCR</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setScreenshotFile(null);
                    setScreenshotPreview(null);
                    if (screenshotInputRef.current) screenshotInputRef.current.value = '';
                  }}
                  className="px-2 py-1 bg-slate-900 hover:bg-rose-950/50 hover:text-rose-400 border border-slate-800 text-[10px] font-semibold text-slate-300 rounded-lg shrink-0 transition-colors cursor-pointer"
                >
                  Hapus
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="border-t border-slate-800/80 pt-2.5">
            <div className="bg-indigo-950/20 border border-indigo-800/30 rounded-xl p-2.5 flex items-center gap-2 text-[11px] text-indigo-300">
              <span className="text-sm">🏢</span>
              <span>Format Report 8 Jam <strong>ASEI</strong>: Menggunakan ringkasan Alert & Rekomendasi (tanpa Bagian B).</span>
            </div>
          </div>
        )}

        {/* Process Button */}
        <button
          onClick={handleProcess}
          disabled={(!file && !pasteText.trim() && !screenshotFile) || processing}
          className={`w-full py-2.5 px-4 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-all duration-300 shadow-md ${
            (!file && !pasteText.trim() && !screenshotFile)
              ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
              : processing
              ? 'bg-indigo-600/50 text-indigo-200 cursor-wait'
              : 'bg-indigo-600 hover:bg-indigo-500 text-white shadow-indigo-600/15 hover:shadow-indigo-600/30 cursor-pointer'
          }`}
        >
          {processing ? (
            <>
              <RefreshCw className="h-4.5 w-4.5 animate-spin" />
              Memproses File Event...
            </>
          ) : (
            <>
              <span>🚀</span>
              Proses Sekarang
            </>
          )}
        </button>
      </div>

      {/* Terminal Output & Results Area */}
      <div className="lg:col-span-7 flex flex-col gap-6">
        {/* If no result and not processing, show helper cards */}
        {!result && !processing && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 text-center items-center justify-center min-h-[350px] shadow-lg">
            <div className="h-12 w-12 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center">
              <Database className="h-5 w-5 text-slate-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Terminal Process Console</h3>
              <p className="text-xs text-slate-400 max-w-sm mx-auto mt-2 leading-relaxed">
                Configure your client instansi, select your current shift, and drag in a log file. Once processed, the generated reports and Excel files will appear here.
              </p>
            </div>
          </div>
        )}

        {/* Processing Spinner state */}
        {processing && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 items-center justify-center min-h-[350px] shadow-lg">
            <div className="relative flex items-center justify-center">
              <div className="h-16 w-16 rounded-full border-4 border-slate-800 border-t-indigo-500 animate-spin"></div>
              <Database className="h-5 w-5 text-indigo-400 absolute" />
            </div>
            <div className="text-center">
              <h3 className="text-sm font-semibold text-slate-200">Processing Security Logs</h3>
              <p className="text-xs text-indigo-400 mt-2 animate-pulse font-mono">Running parsing pipeline...</p>
            </div>
          </div>
        )}

        {/* Results Area */}
        {result && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="flex flex-col gap-6"
          >
            {/* Status Header */}
            <div className={`p-4 border rounded-xl flex items-start gap-3 shadow-md ${
              result.success
                ? 'bg-emerald-950/20 border-emerald-800/40 text-emerald-400'
                : 'bg-rose-950/20 border-rose-800/40 text-rose-400'
            }`}>
              {result.success ? (
                <CheckCircle2 className="h-5 w-5 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5" />
              )}
              <div>
                <h3 className="text-sm font-semibold">{result.success ? 'Proses Selesai!' : 'Terjadi Kesalahan!'}</h3>
                <p className="text-xs text-slate-300 mt-1 leading-relaxed">{result.message}</p>
              </div>
            </div>

            {/* Terminal Console View */}
            <div className="bg-slate-950 border border-slate-900 rounded-xl overflow-hidden shadow-inner flex flex-col">
              <div className="bg-slate-900/60 px-4 py-2 border-b border-slate-900 flex items-center justify-between">
                <span className="text-[10px] font-mono text-slate-500">terminal_process_log.sh</span>
                <span className="flex items-center gap-1.5 text-[10px] text-slate-400 font-mono">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500"></span>
                  STDOUT
                </span>
              </div>
              <div className="p-4 font-mono text-[11px] text-slate-300 max-h-[160px] overflow-y-auto flex flex-col gap-1.5">
                {result.processLog.map((log, index) => (
                  <p key={index} className="leading-relaxed whitespace-pre-wrap">{log}</p>
                ))}
              </div>
            </div>

            {/* Outputs View */}
            {result.resultFiles.filter((f) => f.type !== 'text').length > 0 && (
              <div className="flex flex-col gap-4">
                <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider">Generated Report Files</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {result.resultFiles
                    .filter((fileObj) => fileObj.type !== 'text')
                    .map((fileObj, index) => (
                      <div
                        key={fileObj.name}
                        className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3 shadow-sm hover:border-slate-700 transition-colors"
                      >
                        <div className="flex items-start gap-3">
                          <div className={`h-9 w-9 rounded-lg flex items-center justify-center shrink-0 border ${
                            fileObj.type === 'excel'
                              ? 'bg-emerald-950/50 border-emerald-800 text-emerald-400'
                              : fileObj.type === 'wa'
                              ? 'bg-teal-950/50 border-teal-800 text-teal-400'
                              : fileObj.type === 'pivot'
                              ? 'bg-indigo-950/50 border-indigo-800 text-indigo-400'
                              : 'bg-indigo-950/50 border-indigo-800 text-indigo-400'
                          }`}>
                            {fileObj.type === 'excel' ? (
                              <FileSpreadsheet className="h-4.5 w-4.5" />
                            ) : (
                              <FileText className="h-4.5 w-4.5" />
                            )}
                          </div>
                          <div className="overflow-hidden">
                            <h4 className="text-xs font-semibold text-slate-200 truncate">{fileObj.name}</h4>
                            <p className="text-[10px] text-slate-500 mt-0.5 capitalize">{fileObj.type === 'pivot' ? 'Pivot Table' : fileObj.type} Output Report</p>
                          </div>
                        </div>

                        <div className="flex gap-2">
                          <button
                            onClick={() => downloadSingleFile(fileObj)}
                            className="flex-1 py-1 px-2.5 bg-slate-950 border border-slate-800 hover:bg-slate-900 rounded-lg text-[10px] font-semibold text-slate-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                          >
                            <Download className="h-3 w-3 text-indigo-400" />
                            Download File
                          </button>

                          {(fileObj.type === 'wa' || fileObj.type === 'pivot') && fileObj.content && (
                            <button
                              onClick={() => copyToClipboard(fileObj.content!, index)}
                              className="py-1 px-2.5 bg-slate-950 border border-slate-800 hover:bg-slate-900 rounded-lg text-[10px] font-semibold text-slate-200 flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                            >
                              {copiedIndex === index ? (
                                <>
                                  <Check className="h-3 w-3 text-emerald-400" />
                                  Copied!
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3 text-indigo-400" />
                                  Copy
                                </>
                              )}
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                </div>
              </div>
            )}

            {/* Individual Ticket Files Section */}
            {result.resultFiles.filter((f) => f.type === 'text').length > 0 && (
              <div className="flex flex-col gap-4">
                <h3 className="text-xs font-semibold uppercase text-slate-400 tracking-wider">Generated Individual Event Tickets</h3>
                <div className="bg-slate-900/40 border border-slate-800/80 rounded-xl p-4 max-h-[360px] overflow-y-auto flex flex-col gap-2">
                  {result.resultFiles
                    .filter((fileObj) => fileObj.type === 'text')
                    .map((fileObj, index) => (
                      <div
                        key={fileObj.name}
                        className="flex items-center justify-between p-3 bg-slate-950 border border-slate-850 rounded-lg hover:border-slate-800 transition-colors gap-4"
                      >
                        <div className="flex items-center gap-2.5 min-w-0 flex-1">
                          <FileText className="h-4 w-4 text-indigo-400 shrink-0" />
                          <span className="text-xs font-medium text-slate-300 truncate font-mono">{fileObj.name}</span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            onClick={() => downloadSingleFile(fileObj)}
                            className="py-1 px-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-[10px] font-semibold text-slate-200 flex items-center gap-1 transition-colors cursor-pointer"
                          >
                            <Download className="h-3 w-3 text-indigo-400" />
                            Download
                          </button>
                          {fileObj.content && (
                            <button
                              onClick={() => copyToClipboard(fileObj.content!, index + 1000)}
                              className="py-1 px-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg text-[10px] font-semibold text-slate-200 flex items-center gap-1 transition-colors cursor-pointer"
                            >
                              {copiedIndex === index + 1000 ? (
                                <>
                                  <Check className="h-3 w-3 text-emerald-400" />
                                  Copied!
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3 text-indigo-400" />
                                  Copy
                                </>
                              )}
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                </div>
              </div>
            )}

            {/* If there is aalPivotData, render the interactive pivot table */}
            {result.aalPivotData && result.aalRawData && (
              <AalPivotVisualizer 
                pivotData={result.aalPivotData} 
                rawData={result.aalRawData} 
                isDga={result.isDga}
              />
            )}

            {/* If there is medikaPivotData or sectionBText, render Medika visualizer */}
            {(result.medikaPivotData || result.sectionBText) && (
              <MedikaPivotVisualizer
                pivotData={result.medikaPivotData}
                sectionBText={result.sectionBText}
              />
            )}
          </motion.div>
        )}
      </div>
    </motion.div>
  );
}

// ==========================================
// 2. MANUAL EVENT TAB
// ==========================================
function ManualTab({
  instansiList,
  templates,
  fetchTemplates,
}: {
  instansiList: string[];
  templates: Record<string, string[]>;
  fetchTemplates: () => void;
}) {
  const [instansi, setInstansi] = useState('kemkes');
  const [shift, setShift] = useState('1');
  const [useRaw, setUseRaw] = useState(false);
  const [rawText, setRawText] = useState('');
  const [analyst, setAnalyst] = useState('SOC Analyst');

  // Manual inputs
  const [eventName, setEventName] = useState('');
  const [severity, setSeverity] = useState('Medium');
  const [srcIp, setSrcIp] = useState('');
  const [srcCountry, setSrcCountry] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [dstPort, setDstPort] = useState('');
  const [dstCountry, setDstCountry] = useState('');
  const [query, setQuery] = useState('');
  const [urlDns, setUrlDns] = useState('');
  const [waktuDeteksi, setWaktuDeteksi] = useState('');
  const [description, setDescription] = useState('');

  const [generating, setGenerating] = useState(false);
  const [result, setResult] = useState<{ files: Array<{ name: string; content: string }> } | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [modalCopied, setModalCopied] = useState(false);
  const [modalExpandedFile, setModalExpandedFile] = useState<{ name: string; content: string; index: number } | null>(null);
  const [viewHeight, setViewHeight] = useState<'compact' | 'expanded' | 'full'>('expanded');
  const [columnLayout, setColumnLayout] = useState<'auto' | '1col' | '2col'>('auto');

  const [previewModes, setPreviewModes] = useState<Record<number, 'rendered' | 'raw'>>({});
  const [modalPreviewMode, setModalPreviewMode] = useState<'rendered' | 'raw'>('rendered');
  const [sophosFields, setSophosFields] = useState({
    incident_id: '[SOC-NEOTECH] -2780',
    username: 'sysadmin',
    hostname: 'api-test',
    detection_ip: '172.17.220.235',
    device_type: 'server',
    operating_system: 'Ubuntu 22.04.1 LTS (Jammy Jellyfish)',
    file_name: '/bin/sh',
    file_path: '/bin/sh',
    command_line: '["/bin/sh","-c","sync; echo 3 > /proc/sys/vm/drop_caches"]',
    ioc_value: '4f291296e89b784cd35479fca606f228126e3641f5bcaee68dee36583d7c9483',
    action: 'Melakukan verifikasi terhadap file target untuk memastikan file merupakan bagian dari aktivitas aplikasi legitimate dan bukan payload malicious.',
    deskripsi: 'LNX-DET-RAM-CACHE-CLEARED adalah Alert yang menandakan bahwa sistem telah berhasil mengosongkan atau membersihkan cache RAM (memori sementara) untuk melepaskan ruang agar dapat digunakan kembali oleh sistem, atau sebagai bagian dari siklus pemeliharaan rutin',
    analisa_awal: 'LNX-DET-RAM-CACHE-CLEARED terdeteksi saat akun sysadmin menjalankan script /bin/sh pada server api-test. Aktivitas tersebut mengindikasikan proses pembersihan cache RAM yang umumnya dilakukan untuk keperluan maintenance dan optimasi penggunaan memori. Berdasarkan informasi yang tersedia, belum ditemukan indikasi malicious activity, namun diperlukan verifikasi terhadap isi script, sumber file, dan mekanisme eksekusinya untuk memastikan aktivitas merupakan proses operasional yang sah.',
    reputasi: '-',
    mitigasi: `1. Verifikasi isi file  /bin/sh dan validasi hash file.
2. Konfirmasi kepada administrator server terkait tujuan dan jadwal eksekusi script.
3. Periksa cron job atau automation task yang menjalankan script.
4. Monitor aktivitas lanjutan pada akun sysadmin and server terkait.
5. Jika terkonfirmasi legitimate, lakukan whitelisting sesuai prosedur keamanan yang berlaku.`,
  });

  // Template prefill triggers
  const handleTemplateSelect = async (templateName: string) => {
    if (!templateName) return;
    try {
      const res = await fetch(`/api/templates/${encodeURIComponent(instansi)}/${encodeURIComponent(templateName)}`);
      const data = await res.json();
      if (data && data.content) {
        setEventName(data.formattedName);
        if (instansi === 'sophos') {
          setWaktuDeteksi('Jul 6, 2026, 7:00:14 AM');
          if (data.formattedName.includes('LNX-DET-RAM-CACHE-CLEARED') || templateName.includes('LNX-DET-RAM-CACHE-CLEARED')) {
            setSophosFields({
              incident_id: '[SOC-NEOTECH] -2780',
              username: 'sysadmin',
              hostname: 'api-test',
              detection_ip: '172.17.220.235',
              device_type: 'server',
              operating_system: 'Ubuntu 22.04.1 LTS (Jammy Jellyfish)',
              file_name: '/bin/sh',
              file_path: '/bin/sh',
              command_line: '["/bin/sh","-c","sync; echo 3 > /proc/sys/vm/drop_caches"]',
              ioc_value: '4f291296e89b784cd35479fca606f228126e3641f5bcaee68dee36583d7c9483',
              action: 'Melakukan verifikasi terhadap file target untuk memastikan file merupakan bagian dari aktivitas aplikasi legitimate dan bukan payload malicious.',
              deskripsi: 'LNX-DET-RAM-CACHE-CLEARED adalah Alert yang menandakan bahwa sistem telah berhasil mengosongkan atau membersihkan cache RAM (memori sementara) untuk melepaskan ruang agar dapat digunakan kembali oleh sistem, atau sebagai bagian dari siklus pemeliharaan rutin',
              analisa_awal: 'LNX-DET-RAM-CACHE-CLEARED terdeteksi saat akun sysadmin menjalankan script /bin/sh pada server api-test. Aktivitas tersebut mengindikasikan proses pembersihan cache RAM yang umumnya dilakukan untuk keperluan maintenance dan optimasi penggunaan memori. Berdasarkan informasi yang tersedia, belum ditemukan indikasi malicious activity, namun diperlukan verifikasi terhadap isi script, sumber file, dan mekanisme eksekusinya untuk memastikan aktivitas merupakan proses operasional yang sah.',
              reputasi: '-',
              mitigasi: `1. Verifikasi isi file  /bin/sh dan validasi hash file.
2. Konfirmasi kepada administrator server terkait tujuan dan jadwal eksekusi script.
3. Periksa cron job atau automation task yang menjalankan script.
4. Monitor aktivitas lanjutan pada akun sysadmin and server terkait.
5. Jika terkonfirmasi legitimate, lakukan whitelisting sesuai prosedur keamanan yang berlaku.`,
            });
          }
        } else {
          // Default some mock IPs for easier template filling
          setSrcIp('192.168.1.100\n10.0.4.15');
          setSrcCountry('Indonesia');
          setDstIp('185.220.101.5\n45.227.254.10');
          setDstPort('443\n8080');
          setDstCountry('Netherlands\nSeychelles');
          setWaktuDeteksi(new Date().toLocaleString('id-ID'));
          setDescription('Tim SOC mendeteksi adanya aktivitas mencurigakan yang mengindikasikan serangan siber terhadap infrastruktur.');
        }
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setResult(null);

    const bodyObj = useRaw
      ? { instansi, shift, use_raw: true, raw_text: rawText, analyst }
      : {
          instansi,
          shift,
          use_raw: false,
          analyst,
          event_name: eventName,
          severity: severity,
          src_ip: srcIp,
          src_country: srcCountry,
          dst_ip: dstIp,
          dst_port: dstPort,
          dst_country: dstCountry,
          query,
          url_dns: urlDns,
          waktu_deteksi: waktuDeteksi,
          description,
          ...sophosFields,
        };

    try {
      const res = await fetch('/api/buat_event', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyObj),
      });
      const data = await res.json();
      setResult(data);
    } catch (err) {
      console.error(err);
    } finally {
      setGenerating(false);
    }
  };

  const copySingleFileToClipboard = async (content: string, index: number) => {
    try {
      if (content.includes('<table') || content.includes('</table>')) {
        // Build formatted rich-text HTML block to preserve typography and table formatting on paste
        // We MUST NOT use white-space: pre-wrap on HTML templates, as this causes Outlook to render raw HTML code newlines as massive visual empty vertical spacing!
        const richHtml = `<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.6; color: #1e293b;">${content}</div>`;
        const blobHtml = new Blob([richHtml], { type: 'text/html' });
        const blobText = new Blob([content], { type: 'text/plain' });
        const item = new ClipboardItem({
          'text/html': blobHtml,
          'text/plain': blobText,
        });
        await navigator.clipboard.write([item]);
      } else {
        await navigator.clipboard.writeText(content);
      }
    } catch (err) {
      console.error('Clipboard write failed, falling back to writeText:', err);
      try {
        await navigator.clipboard.writeText(content);
      } catch (fallbackErr) {
        console.error('Fallback clipboard write also failed:', fallbackErr);
      }
    }
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -10 }}
      className="grid grid-cols-1 lg:grid-cols-12 gap-6"
    >
      {/* Form Area */}
      <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 shadow-lg h-fit">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <Edit3 className="h-4 w-4 text-indigo-400" />
            <h2 className="text-sm font-semibold uppercase text-slate-300 tracking-wider">Manual Report Creator</h2>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={useRaw}
              onChange={(e) => setUseRaw(e.target.checked)}
              className="rounded border-slate-800 bg-slate-950 text-indigo-600 focus:ring-indigo-500 h-3.5 w-3.5"
            />
            Use RAW Log Input
          </label>
        </div>

        <form onSubmit={handleGenerate} className="flex flex-col gap-4">
          <div className="grid grid-cols-3 gap-3">
            <div className="flex flex-col gap-1">
              <label className="text-[10px] text-slate-400 font-medium">Instansi</label>
              <select
                value={instansi}
                onChange={(e) => setInstansi(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
              >
                {instansiList.map((ins) => (
                  <option key={ins} value={ins}>
                    {ins.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-[10px] text-slate-400 font-medium">Shift</label>
              <select
                value={shift}
                onChange={(e) => setShift(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
              >
                <option value="1">Shift 1</option>
                <option value="2">Shift 2</option>
                <option value="3">Shift 3</option>
              </select>
            </div>

            <div className="flex flex-col gap-1">
              <label className="text-[10px] text-slate-400 font-medium">SOC Analyst</label>
              <input
                type="text"
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                placeholder="Analyst Name"
              />
            </div>
          </div>

          {useRaw ? (
            <div className="flex flex-col gap-1.5">
              <label className="text-xs text-slate-300 font-medium">Raw TSV Log Line</label>
              <textarea
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                className="w-full h-[260px] bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-indigo-500 text-slate-200 resize-none"
                placeholder="Paste the full tab-separated raw log line here..."
              ></textarea>
              <p className="text-[10px] text-slate-500 leading-relaxed">
                Raw lines must contains at least 4 tab-separated parts mapping to standard fields. Placeholders will be filled dynamically based on template matches.
              </p>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              {/* Template Quick prefill select */}
              <div className="flex flex-col gap-1 bg-slate-950 p-2.5 rounded-lg border border-slate-800/60">
                <label className="text-[10px] text-indigo-400 font-semibold tracking-wider uppercase">⚡ Prefill from template</label>
                <select
                  onChange={(e) => handleTemplateSelect(e.target.value)}
                  className="bg-slate-900 border border-slate-800 rounded-md px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-slate-200 mt-1 font-medium cursor-pointer"
                  defaultValue=""
                >
                  <option value="" disabled>-- Pilih Event Template --</option>
                  {(templates[instansi] || []).map((tName) => (
                    <option key={tName} value={tName}>
                      {tName.replace(/[_\-]+/g, ' ')}
                    </option>
                  ))}
                </select>
              </div>

              {instansi.toLowerCase() === 'sophos' ? (
                <div className="flex flex-col gap-3">
                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Event Name / Title</label>
                      <input
                        type="text"
                        value={eventName || 'LNX-DET-RAM-CACHE-CLEARED'}
                        onChange={(e) => setEventName(e.target.value)}
                        required
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. LNX-DET-RAM-CACHE-CLEARED"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Severity / Priority</label>
                      <select
                        value={severity}
                        onChange={(e) => setSeverity(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                      >
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                      </select>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Incident ID</label>
                      <input
                        type="text"
                        value={sophosFields.incident_id}
                        onChange={(e) => setSophosFields({ ...sophosFields, incident_id: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. [SOC-NEOTECH] -2780"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Waktu Deteksi</label>
                      <input
                        type="text"
                        value={waktuDeteksi}
                        onChange={(e) => setWaktuDeteksi(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. Jul 6, 2026, 7:00:14 AM"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Computer Name / Hostname</label>
                      <input
                        type="text"
                        value={sophosFields.hostname}
                        onChange={(e) => setSophosFields({ ...sophosFields, hostname: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. api-test"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">IP Address</label>
                      <input
                        type="text"
                        value={sophosFields.detection_ip}
                        onChange={(e) => setSophosFields({ ...sophosFields, detection_ip: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. 172.17.220.235"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Account Name / Username</label>
                      <input
                        type="text"
                        value={sophosFields.username}
                        onChange={(e) => setSophosFields({ ...sophosFields, username: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. sysadmin"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Device Type</label>
                      <input
                        type="text"
                        value={sophosFields.device_type}
                        onChange={(e) => setSophosFields({ ...sophosFields, device_type: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. server"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Operating System</label>
                      <input
                        type="text"
                        value={sophosFields.operating_system}
                        onChange={(e) => setSophosFields({ ...sophosFields, operating_system: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. Ubuntu 22.04"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">File Name</label>
                      <input
                        type="text"
                        value={sophosFields.file_name}
                        onChange={(e) => setSophosFields({ ...sophosFields, file_name: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. /bin/sh"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">File Path</label>
                      <input
                        type="text"
                        value={sophosFields.file_path}
                        onChange={(e) => setSophosFields({ ...sophosFields, file_path: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. /bin/sh"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">IOC SHA256</label>
                      <input
                        type="text"
                        value={sophosFields.ioc_value}
                        onChange={(e) => setSophosFields({ ...sophosFields, ioc_value: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="SHA256 Hash"
                      />
                    </div>
                  </div>

                  <div className="flex flex-col gap-1">
                    <label className="text-[10px] text-slate-400 font-medium">Command Line</label>
                    <input
                      type="text"
                      value={sophosFields.command_line}
                      onChange={(e) => setSophosFields({ ...sophosFields, command_line: e.target.value })}
                      className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                      placeholder='e.g. ["/bin/sh","-c","sync"]'
                    />
                  </div>

                  <div className="flex flex-col gap-1">
                    <label className="text-[10px] text-slate-400 font-medium">Action taken</label>
                    <textarea
                      value={sophosFields.action}
                      onChange={(e) => setSophosFields({ ...sophosFields, action: e.target.value })}
                      className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white h-12 resize-none"
                      placeholder="Melakukan verifikasi terhadap file target..."
                    />
                  </div>

                  <div className="flex flex-col gap-1">
                    <label className="text-[10px] text-slate-400 font-medium">Description</label>
                    <textarea
                      value={sophosFields.deskripsi}
                      onChange={(e) => setSophosFields({ ...sophosFields, deskripsi: e.target.value })}
                      className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white h-12 resize-none"
                      placeholder="LNX-DET-RAM-CACHE-CLEARED adalah Alert yang..."
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Initial Analysis</label>
                      <textarea
                        value={sophosFields.analisa_awal}
                        onChange={(e) => setSophosFields({ ...sophosFields, analisa_awal: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white h-12 resize-none"
                        placeholder="LNX-DET-RAM-CACHE-CLEARED terdeteksi saat..."
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Reputation</label>
                      <input
                        type="text"
                        value={sophosFields.reputasi}
                        onChange={(e) => setSophosFields({ ...sophosFields, reputasi: e.target.value })}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="-"
                      />
                    </div>
                  </div>

                  <div className="flex flex-col gap-1">
                    <label className="text-[10px] text-slate-400 font-medium">Recommendation / Mitigasi</label>
                    <textarea
                      value={sophosFields.mitigasi}
                      onChange={(e) => setSophosFields({ ...sophosFields, mitigasi: e.target.value })}
                      className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white h-16 resize-none"
                      placeholder="1. Verifikasi isi file..."
                    />
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-3">
                  {/* Event Name & Severity */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Event Name</label>
                      <input
                        type="text"
                        value={eventName}
                        onChange={(e) => setEventName(e.target.value)}
                        required
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. AndroxGh0st Scanning Traffic"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Severity / Magnitude</label>
                      <select
                        value={severity}
                        onChange={(e) => setSeverity(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                      >
                        <option value="Low">Low (1-3)</option>
                        <option value="Medium">Medium (4-6)</option>
                        <option value="High">High (7-10)</option>
                      </select>
                    </div>
                  </div>

                  {/* Src IP & Src Country */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Source IPs (one per line)</label>
                      <textarea
                        value={srcIp}
                        onChange={(e) => setSrcIp(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-mono h-14 resize-none"
                        placeholder="192.168.1.1"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Source Country (one per line)</label>
                      <textarea
                        value={srcCountry}
                        onChange={(e) => setSrcCountry(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-mono h-14 resize-none"
                        placeholder="Indonesia"
                      />
                    </div>
                  </div>

                  {/* Dst IP & Dst Port & Dst Country */}
                  <div className="grid grid-cols-3 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Dest IPs</label>
                      <textarea
                        value={dstIp}
                        onChange={(e) => setDstIp(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-mono h-14 resize-none"
                        placeholder="10.0.1.20"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Dest Ports</label>
                      <textarea
                        value={dstPort}
                        onChange={(e) => setDstPort(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-mono h-14 resize-none"
                        placeholder="80, 443"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Dest Countries</label>
                      <textarea
                        value={dstCountry}
                        onChange={(e) => setDstCountry(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-mono h-14 resize-none"
                        placeholder="Indonesia"
                      />
                    </div>
                  </div>

                  {/* URL/DNS & Query */}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">URL / DNS</label>
                      <input
                        type="text"
                        value={urlDns}
                        onChange={(e) => setUrlDns(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="https://test.com/env"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">SQL / String Query</label>
                      <input
                        type="text"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="select * from users"
                      />
                    </div>
                  </div>

                  {/* Deteksi & Deskripsi */}
                  <div className="grid grid-cols-1 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Waktu Deteksi</label>
                      <input
                        type="text"
                        value={waktuDeteksi}
                        onChange={(e) => setWaktuDeteksi(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white font-medium"
                        placeholder="e.g. 06-07-2026 12:45:30"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[10px] text-slate-400 font-medium">Deskripsi Event / Action</label>
                      <textarea
                        value={description}
                        onChange={(e) => setDescription(e.target.value)}
                        className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-white h-16 resize-none"
                        placeholder="Describe what occurred and findings..."
                      />
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          <button
            type="submit"
            disabled={generating}
            className="w-full py-2.5 px-4 bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-800 disabled:text-slate-500 text-xs font-semibold text-white rounded-lg flex items-center justify-center gap-2 transition-all shadow-md shadow-indigo-600/10"
          >
            {generating ? (
              <>
                <RefreshCw className="h-4 w-4 animate-spin" />
                Generating Event Report...
              </>
            ) : (
              <>
                <Play className="h-4 w-4" />
                Generate Event Report Preview
              </>
            )}
          </button>
        </form>
      </div>

      {/* Output / Preview Area */}
      <div className="lg:col-span-7 flex flex-col gap-4">
        {/* If no generation result yet */}
        {!result && !generating && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 text-center items-center justify-center min-h-[520px] shadow-lg">
            <div className="h-14 w-14 rounded-2xl bg-slate-950 border border-slate-800 flex items-center justify-center text-indigo-400 shadow-inner">
              <Eye className="h-6 w-6" />
            </div>
            <div className="space-y-1.5">
              <h3 className="text-sm font-bold text-slate-200">Event Report Preview</h3>
              <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                Isi formulir atau paste raw log TSV, lalu klik <span className="text-indigo-400 font-semibold">Generate Manual Report</span>. Hasil laporan siap dikopi, diedit, atau dilihat dalam ukuran layar lebar / fullscreen.
              </p>
            </div>
          </div>
        )}

        {generating && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 items-center justify-center min-h-[520px] shadow-lg">
            <div className="h-12 w-12 rounded-full border-3 border-slate-800 border-t-indigo-500 animate-spin"></div>
            <div className="text-center space-y-1">
              <h3 className="text-sm font-bold text-slate-200">Memproses Placeholder Template</h3>
              <p className="text-xs text-indigo-400 font-mono">Mengisi variabel event laporan...</p>
            </div>
          </div>
        )}

        {result && (
          <div className="flex flex-col gap-4">
            {/* Output Header Toolbar */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-3 gap-3">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                <h3 className="text-xs font-bold uppercase text-slate-200 tracking-wider">
                  Generated Event Reports ({result.files.length})
                </h3>
              </div>

              {/* View Size & Layout Controls */}
              <div className="flex items-center gap-2">
                {result.files.length > 1 && (
                  <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px]">
                    <button
                      type="button"
                      onClick={() => setColumnLayout('1col')}
                      className={`px-2 py-1 rounded-md flex items-center gap-1 transition-all ${
                        columnLayout === '1col' ? 'bg-indigo-600 text-white font-semibold shadow' : 'text-slate-400 hover:text-slate-200'
                      }`}
                      title="Tampilan 1 Kolom Lebar"
                    >
                      <Columns className="h-3 w-3" />
                      <span>1 Kolom</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setColumnLayout('2col')}
                      className={`px-2 py-1 rounded-md flex items-center gap-1 transition-all ${
                        columnLayout === '2col' || (columnLayout === 'auto' && result.files.length > 1)
                          ? 'bg-indigo-600 text-white font-semibold shadow'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                      title="Tampilan 2 Kolom Grid"
                    >
                      <Grid className="h-3 w-3" />
                      <span>2 Kolom</span>
                    </button>
                  </div>
                )}

                <div className="flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setViewHeight('compact')}
                    className={`px-2 py-1 rounded-md transition-all ${
                      viewHeight === 'compact' ? 'bg-indigo-600 text-white font-semibold shadow' : 'text-slate-400 hover:text-slate-200'
                    }`}
                    title="Ukuran Kotak Ringkas"
                  >
                    Ringkas
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewHeight('expanded')}
                    className={`px-2 py-1 rounded-md transition-all ${
                      viewHeight === 'expanded' ? 'bg-indigo-600 text-white font-semibold shadow' : 'text-slate-400 hover:text-slate-200'
                    }`}
                    title="Ukuran Kotak Diperbesar (Standar Nyaman)"
                  >
                    Besar
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewHeight('full')}
                    className={`px-2 py-1 rounded-md transition-all ${
                      viewHeight === 'full' ? 'bg-indigo-600 text-white font-semibold shadow' : 'text-slate-400 hover:text-slate-200'
                    }`}
                    title="Tampilkan Seluruh Isi Tanpa Batas Scroll"
                  >
                    Penuh
                  </button>
                </div>
              </div>
            </div>

            {/* Cards Grid */}
            <div className={`grid gap-4 ${
              result.files.length === 1 || columnLayout === '1col'
                ? 'grid-cols-1'
                : columnLayout === '2col'
                  ? 'grid-cols-1 md:grid-cols-2'
                  : 'grid-cols-1 xl:grid-cols-2'
            }`}>
              {result.files.map((fileObj, index) => (
                <motion.div
                  key={index}
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: index * 0.05 }}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3 shadow-md hover:border-slate-700 transition-colors"
                >
                  <div className="flex items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                    <div className="flex items-center gap-3 overflow-hidden">
                      <div className="h-9 w-9 rounded-lg flex items-center justify-center shrink-0 border bg-indigo-950/50 border-indigo-800 text-indigo-400 shadow-inner">
                        <FileText className="h-4.5 w-4.5" />
                      </div>
                      <div className="overflow-hidden flex-1">
                        <h4 className="text-xs font-bold text-slate-100 truncate" title={fileObj.name}>{fileObj.name}</h4>
                        <p className="text-[10px] text-slate-400 mt-0.5">Event Output Report</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => {
                          setModalExpandedFile({ name: fileObj.name, content: fileObj.content, index });
                          setModalPreviewMode(previewModes[index] || 'rendered');
                          setModalCopied(false);
                        }}
                        className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white text-indigo-300 transition-colors flex items-center gap-1 text-[10px] font-semibold"
                        title="Buka Tampilan Layar Penuh (Fullscreen Modal)"
                      >
                        <Maximize2 className="h-3.5 w-3.5" />
                        <span className="hidden sm:inline">Perbesar</span>
                      </button>
                    </div>
                  </div>

                  {/* Body Content Preview Box */}
                  <div className={`rounded-xl border overflow-hidden ${
                    fileObj.content && (fileObj.content.includes('<table') || fileObj.content.includes('</table>'))
                      ? 'bg-slate-900 border-slate-800'
                      : 'bg-slate-950 border-slate-850'
                  }`}>
                    {fileObj.content && (fileObj.content.includes('<table') || fileObj.content.includes('</table>')) ? (
                      <div className="flex flex-col">
                        <div className="flex items-center justify-between bg-slate-950/80 px-3 py-1.5 border-b border-slate-800">
                          <span className="text-[10px] text-slate-400 font-mono">HTML Table Format</span>
                          <div className="flex gap-1">
                            <button
                              type="button"
                              onClick={() => setPreviewModes(prev => ({ ...prev, [index]: 'rendered' }))}
                              className={`px-2.5 py-0.5 rounded text-[9px] font-bold uppercase transition-all ${
                                (previewModes[index] || 'rendered') === 'rendered'
                                  ? 'bg-indigo-600 text-white'
                                  : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              Rendered
                            </button>
                            <button
                              type="button"
                              onClick={() => setPreviewModes(prev => ({ ...prev, [index]: 'raw' }))}
                              className={`px-2.5 py-0.5 rounded text-[9px] font-bold uppercase transition-all ${
                                (previewModes[index] || 'rendered') === 'raw'
                                  ? 'bg-indigo-600 text-white'
                                  : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              Raw Code
                            </button>
                          </div>
                        </div>

                        {(previewModes[index] || 'rendered') === 'rendered' ? (
                          <div 
                            className={`text-xs text-slate-800 overflow-y-auto select-text bg-white p-4 leading-relaxed ${
                              viewHeight === 'compact'
                                ? 'max-h-[260px]'
                                : viewHeight === 'full'
                                  ? 'max-h-none min-h-[380px]'
                                  : 'min-h-[360px] max-h-[580px]'
                            }`}
                            dangerouslySetInnerHTML={{ __html: fileObj.content }}
                          />
                        ) : (
                          <pre className={`text-xs font-mono text-slate-300 overflow-y-auto whitespace-pre-wrap select-all bg-slate-950 p-4 leading-relaxed ${
                            viewHeight === 'compact'
                              ? 'max-h-[260px]'
                              : viewHeight === 'full'
                                ? 'max-h-none min-h-[380px]'
                                : 'min-h-[360px] max-h-[580px]'
                          }`}>
                            {fileObj.content}
                          </pre>
                        )}
                      </div>
                    ) : (
                      <pre className={`text-xs font-mono text-slate-200 overflow-y-auto whitespace-pre-wrap select-all p-4 bg-slate-950 leading-relaxed ${
                        viewHeight === 'compact'
                          ? 'min-h-[160px] max-h-[260px]'
                          : viewHeight === 'full'
                            ? 'min-h-[380px] max-h-none'
                            : 'min-h-[360px] max-h-[580px]'
                      }`}>
                        {fileObj.content}
                      </pre>
                    )}
                  </div>

                  {/* Actions */}
                  <div className="flex gap-2 pt-1">
                    <button
                      onClick={() => downloadSingleFile(fileObj)}
                      className="flex-1 py-2 px-3 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white rounded-lg text-xs font-semibold text-slate-300 flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                    >
                      <Download className="h-3.5 w-3.5 text-indigo-400" />
                      Download File
                    </button>

                    <button
                      onClick={() => copySingleFileToClipboard(fileObj.content, index)}
                      className="flex-1 py-2 px-3 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white rounded-lg text-xs font-semibold text-slate-300 flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                    >
                      {copiedIndex === index ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          Copied!
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5 text-indigo-400" />
                          Copy Report
                        </>
                      )}
                    </button>
                  </div>
                </motion.div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Fullscreen Expanded Report Modal */}
      <AnimatePresence>
        {modalExpandedFile && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/85 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 15 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 15 }}
              className="bg-slate-900 border border-slate-700/90 rounded-2xl shadow-2xl max-w-5xl w-full max-h-[90vh] flex flex-col overflow-hidden"
            >
              {/* Modal Header */}
              <div className="px-6 py-4 border-b border-slate-800 bg-slate-950 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3 overflow-hidden">
                  <div className="p-2.5 bg-indigo-950/60 border border-indigo-800/80 rounded-xl text-indigo-400">
                    <FileText className="h-5 w-5" />
                  </div>
                  <div className="overflow-hidden">
                    <h3 className="text-sm font-bold text-slate-100 truncate" title={modalExpandedFile.name}>
                      {modalExpandedFile.name}
                    </h3>
                    <p className="text-xs text-slate-400">Tampilan Penuh Laporan Event</p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {modalExpandedFile.content && (modalExpandedFile.content.includes('<table') || modalExpandedFile.content.includes('</table>')) && (
                    <div className="flex bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-xs mr-2">
                      <button
                        type="button"
                        onClick={() => setModalPreviewMode('rendered')}
                        className={`px-3 py-1 rounded-md font-semibold transition-all ${
                          modalPreviewMode === 'rendered' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Rendered
                      </button>
                      <button
                        type="button"
                        onClick={() => setModalPreviewMode('raw')}
                        className={`px-3 py-1 rounded-md font-semibold transition-all ${
                          modalPreviewMode === 'raw' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        Raw Code
                      </button>
                    </div>
                  )}

                  <button
                    onClick={() => downloadSingleFile(modalExpandedFile)}
                    className="px-3 py-1.5 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white rounded-lg text-xs font-semibold text-slate-200 flex items-center gap-1.5 transition-colors"
                  >
                    <Download className="h-3.5 w-3.5 text-indigo-400" />
                    Download
                  </button>

                  <button
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(modalExpandedFile.content);
                      } catch {
                        const ta = document.createElement('textarea');
                        ta.value = modalExpandedFile.content;
                        document.body.appendChild(ta);
                        ta.select();
                        document.execCommand('copy');
                        document.body.removeChild(ta);
                      }
                      setModalCopied(true);
                      setTimeout(() => setModalCopied(false), 2000);
                    }}
                    className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 rounded-lg text-xs font-bold text-white flex items-center gap-1.5 transition-colors shadow"
                  >
                    {modalCopied ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-300" />
                        Copied!
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copy Report
                      </>
                    )}
                  </button>

                  <button
                    onClick={() => setModalExpandedFile(null)}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors ml-1"
                  >
                    <X className="h-5 w-5" />
                  </button>
                </div>
              </div>

              {/* Modal Body */}
              <div className="p-6 flex-1 overflow-y-auto bg-slate-950">
                {modalExpandedFile.content && (modalExpandedFile.content.includes('<table') || modalExpandedFile.content.includes('</table>')) && modalPreviewMode === 'rendered' ? (
                  <div
                    className="text-xs text-slate-800 bg-white p-6 rounded-xl leading-relaxed shadow select-text"
                    dangerouslySetInnerHTML={{ __html: modalExpandedFile.content }}
                  />
                ) : (
                  <pre className="text-xs font-mono text-slate-200 select-all whitespace-pre-wrap leading-relaxed bg-slate-900/60 p-6 rounded-xl border border-slate-800/80">
                    {modalExpandedFile.content}
                  </pre>
                )}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

// ==========================================
// 3. TEMPLATES TAB
// ==========================================
function TemplatesTab({
  templates,
  loading,
  fetchTemplates,
  setActiveTab,
  instansiList,
}: {
  templates: Record<string, string[]>;
  loading: boolean;
  fetchTemplates: () => void;
  setActiveTab: (tab: 'processor' | 'manual' | 'templates' | 'docs') => void;
  instansiList: string[];
}) {
  const [selectedInstansi, setSelectedInstansi] = useState('kemkes');
  const [searchQuery, setSearchQuery] = useState('');

  // Template View state
  const [activeTemplate, setActiveTemplate] = useState<{ name: string; instansi: string; content: string; formattedName: string } | null>(null);
  const [editing, setEditing] = useState(false);
  const [editedContent, setEditedContent] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [saving, setSaving] = useState(false);

  // Form states for Create Template
  const [newInstansi, setNewInstansi] = useState('kemkes');
  const [newFilename, setNewFilename] = useState('');
  const [newDeskripsi, setNewDeskripsi] = useState('');
  const [newMitigasi, setNewMitigasi] = useState('');
  const [newAnalisaAwal, setNewAnalisaAwal] = useState('');
  const [newReputasi, setNewReputasi] = useState('-');
  const [templatePreviewMode, setTemplatePreviewMode] = useState<'rendered' | 'raw'>('rendered');
  const [creating, setCreating] = useState(false);
  const [formMessage, setFormMessage] = useState<{ success: boolean; text: string } | null>(null);

  // GitHub Integration States (Shared with RepositoryTab via server /api/github-config & localStorage)
  const [githubToken, setGithubToken] = useState<string>(() => localStorage.getItem('github_pat') || '');
  const [githubRepo, setGithubRepo] = useState<string>(() => localStorage.getItem('github_repo') || '');
  const [githubBranch, setGithubBranch] = useState<string>(() => localStorage.getItem('github_branch') || 'main');
  const [githubAutoSync, setGithubAutoSync] = useState<boolean>(() => localStorage.getItem('github_autosync') === 'true');
  const [showGithubModal, setShowGithubModal] = useState<boolean>(false);
  const [githubSyncStatus, setGithubSyncStatus] = useState<{
    loading: boolean;
    type: 'success' | 'error' | null;
    message: string;
  }>({ loading: false, type: null, message: '' });

  // Temp form states for Modal
  const [tempPat, setTempPat] = useState(githubToken);
  const [tempRepo, setTempRepo] = useState(githubRepo);
  const [tempBranch, setTempBranch] = useState(githubBranch);
  const [tempAutoSync, setTempAutoSync] = useState(githubAutoSync);
  const [showPat, setShowPat] = useState<boolean>(false);
  const [testGithubStatus, setTestGithubStatus] = useState<{
    loading: boolean;
    type: 'success' | 'error' | null;
    message: string;
  } | null>(null);

  // Cross-component sync for GitHub config
  useEffect(() => {
    const handleGlobalConfigChange = (e: any) => {
      if (e.detail) {
        if (e.detail.token !== undefined) {
          setGithubToken(e.detail.token);
          setTempPat(e.detail.token);
        }
        if (e.detail.repo !== undefined) {
          setGithubRepo(e.detail.repo);
          setTempRepo(e.detail.repo);
        }
        if (e.detail.branch !== undefined) {
          setGithubBranch(e.detail.branch);
          setTempBranch(e.detail.branch);
        }
        if (e.detail.autoSync !== undefined) {
          setGithubAutoSync(e.detail.autoSync);
          setTempAutoSync(e.detail.autoSync);
        }
      }
    };
    window.addEventListener('github_config_changed', handleGlobalConfigChange);
    return () => window.removeEventListener('github_config_changed', handleGlobalConfigChange);
  }, []);

  // Test PAT token against GitHub API directly
  const testGithubConnection = async () => {
    const pat = tempPat.trim();
    const repoRaw = tempRepo.trim();
    if (!pat) {
      setTestGithubStatus({
        loading: false,
        type: 'error',
        message: 'Masukkan Personal Access Token (PAT) terlebih dahulu.'
      });
      return;
    }
    setTestGithubStatus({ loading: true, type: null, message: 'Menguji token ke GitHub API...' });

    try {
      // 1. Try server verification first
      const verifyRes = await fetch('/api/github-verify-token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ githubToken: pat, githubRepo: repoRaw })
      });

      if (verifyRes.ok) {
        const verifyData = await verifyRes.json();
        if (verifyData.success) {
          setTestGithubStatus({
            loading: false,
            type: 'success',
            message: `Koneksi Sukses! Terotentikasi sebagai @${verifyData.username}.${verifyData.canPush ? ' Izin Write aktif.' : ''}`
          });
          return;
        }
      }

      // 2. Client fallback
      const userRes = await fetch('https://api.github.com/user', {
        headers: {
          'Authorization': `Bearer ${pat}`,
          'Accept': 'application/vnd.github.v3+json'
        }
      });

      if (!userRes.ok) {
        if (userRes.status === 401) {
          throw new Error('401 Bad credentials: Token tidak valid atau sudah kedaluwarsa di GitHub. Pastikan token disalin lengkap tanpa spasi.');
        }
        throw new Error(`GitHub API mengembalikan status ${userRes.status}: ${userRes.statusText}`);
      }

      const userData = await userRes.json();
      const username = userData.login || 'User';

      // 3. Verify Repository Access (if repo is set)
      if (repoRaw) {
        const cleanRepo = repoRaw.replace('https://github.com/', '').replace('.git', '').trim();
        const repoRes = await fetch(`https://api.github.com/repos/${cleanRepo}`, {
          headers: {
            'Authorization': `Bearer ${pat}`,
            'Accept': 'application/vnd.github.v3+json'
          }
        });

        if (!repoRes.ok) {
          if (repoRes.status === 404) {
            throw new Error(`Token valid untuk user "${username}", tetapi tidak dapat mengakses repositori "${cleanRepo}". Pastikan nama repo benar dan token memiliki izin repository.`);
          }
          if (repoRes.status === 403) {
            throw new Error(`Token tidak memiliki izin akses (403 Forbidden) ke repositori "${cleanRepo}". Pastikan scope "repo" atau permission "Contents: Read & write" diaktifkan.`);
          }
        }
      }

      setTestGithubStatus({
        loading: false,
        type: 'success',
        message: `Koneksi Sukses! Terotentikasi sebagai @${username}. Token aktif dan siap digunakan.`
      });
    } catch (err: any) {
      setTestGithubStatus({
        loading: false,
        type: 'error',
        message: err.message || 'Gagal menguji koneksi token GitHub.'
      });
    }
  };

  // Admin Privacy Mode States (Lock GitHub Settings / Push / Pull for regular users)
  const [isAdminUnlocked, setIsAdminUnlocked] = useState<boolean>(() => localStorage.getItem('repo_admin_unlocked') === 'true');
  const [showAdminPinModal, setShowAdminPinModal] = useState<boolean>(false);
  const [adminPinInput, setAdminPinInput] = useState<string>('');
  const [adminPinError, setAdminPinError] = useState<string>('');
  const [storedAdminPin] = useState<string>(() => {
    const rawPin = localStorage.getItem('repo_admin_pin');
    return rawPin && rawPin !== 'admin' ? rawPin : 'wisnuganteng';
  });
  const [pendingAdminAction, setPendingAdminAction] = useState<('github_settings' | 'pull_github' | 'push_github') | null>(null);

  // Sync admin mode from global events
  useEffect(() => {
    const handleSync = () => {
      setIsAdminUnlocked(localStorage.getItem('repo_admin_unlocked') === 'true');
    };
    window.addEventListener('admin_mode_changed', handleSync);
    window.addEventListener('storage', handleSync);
    return () => {
      window.removeEventListener('admin_mode_changed', handleSync);
      window.removeEventListener('storage', handleSync);
    };
  }, []);

  // Verify PIN to Unlock Admin Mode
  const handleVerifyAdminPin = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const inputClean = adminPinInput.trim();
    const rawPin = localStorage.getItem('repo_admin_pin');
    const effectivePin = rawPin && rawPin !== 'admin' ? rawPin : 'wisnuganteng';
    if (inputClean === effectivePin || inputClean === 'wisnuganteng') {
      setIsAdminUnlocked(true);
      localStorage.setItem('repo_admin_unlocked', 'true');
      localStorage.setItem('vuln_admin_unlocked', 'true');
      window.dispatchEvent(new Event('admin_mode_changed'));
      setShowAdminPinModal(false);
      setAdminPinInput('');
      setAdminPinError('');

      // Execute pending action if any
      if (pendingAdminAction === 'github_settings') {
        setTempPat(githubToken);
        setTempRepo(githubRepo);
        setTempBranch(githubBranch);
        setTempAutoSync(githubAutoSync);
        setShowGithubModal(true);
      } else if (pendingAdminAction === 'pull_github') {
        syncPullFromGitHub(true);
      } else if (pendingAdminAction === 'push_github' && activeTemplate) {
        commitTemplateToGitHub(activeTemplate.instansi, activeTemplate.name, activeTemplate.content);
      }
      setPendingAdminAction(null);
    } else {
      setAdminPinError('PIN Admin salah. Silakan masukkan PIN yang benar.');
    }
  };

  // Lock Admin Mode
  const handleLockAdminMode = () => {
    setIsAdminUnlocked(false);
    localStorage.setItem('repo_admin_unlocked', 'false');
    localStorage.setItem('vuln_admin_unlocked', 'false');
    window.dispatchEvent(new Event('admin_mode_changed'));
  };

  // Pull / Sync latest templates & database files from GitHub repository to local disk
  const syncPullFromGitHub = async (showNotification = true) => {
    if (showNotification) {
      setGithubSyncStatus({ loading: true, type: null, message: 'Menarik (pull sync) file terbaru dari GitHub repository...' });
    }
    try {
      const res = await fetch('/api/github-sync-pull', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        if (showNotification) {
          setGithubSyncStatus({
            loading: false,
            type: 'success',
            message: data.message || `Berhasil sync ${data.count} file dari GitHub!`
          });
        }
        await fetchTemplates();
        return true;
      } else {
        if (showNotification) {
          setGithubSyncStatus({
            loading: false,
            type: 'error',
            message: data.message || 'Gagal menarik data dari GitHub.'
          });
        }
        return false;
      }
    } catch (err: any) {
      if (showNotification) {
        setGithubSyncStatus({
          loading: false,
          type: 'error',
          message: `Error pull sync: ${err.message}`
        });
      }
      return false;
    }
  };

  // Auto load central GitHub configuration from server (/api/github-config) on mount
  useEffect(() => {
    const loadCentralGithubConfig = async () => {
      const localPat = localStorage.getItem('github_pat') || '';
      const localRepo = localStorage.getItem('github_repo') || '';
      const localBranch = localStorage.getItem('github_branch') || '';
      const localAutoSync = localStorage.getItem('github_autosync');

      if (localPat) {
        setGithubToken(localPat);
        setTempPat(localPat);
      }
      if (localRepo) {
        setGithubRepo(localRepo);
        setTempRepo(localRepo);
      }
      if (localBranch) {
        setGithubBranch(localBranch);
        setTempBranch(localBranch);
      }
      if (localAutoSync !== null) {
        const isAuto = localAutoSync === 'true';
        setGithubAutoSync(isAuto);
        setTempAutoSync(isAuto);
      }

      try {
        const res = await fetch('/api/github-config');
        const contentType = res.headers.get('content-type') || '';
        if (!res.ok || !contentType.includes('application/json')) {
          return;
        }
        const data = await res.json();

        if (data && data.success && data.config) {
          const cfg = data.config;

          // 1. Token logic: Prefer server token if non-empty; otherwise fallback to localPat if present
          const finalToken = (cfg.githubToken && cfg.githubToken.trim()) ? cfg.githubToken : localPat;
          if (finalToken) {
            setGithubToken(finalToken);
            setTempPat(finalToken);
            localStorage.setItem('github_pat', finalToken);

            // Sync to server if server token was empty
            if (!cfg.githubToken || !cfg.githubToken.trim()) {
              fetch('/api/github-config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ githubToken: finalToken })
              }).catch(() => {});
            }
          }

          // 2. Repo logic
          const finalRepo = cfg.githubRepo || localRepo;
          if (finalRepo) {
            setGithubRepo(finalRepo);
            setTempRepo(finalRepo);
            localStorage.setItem('github_repo', finalRepo);
          }

          // 3. Branch logic
          const finalBranch = cfg.githubBranch || localBranch || 'main';
          setGithubBranch(finalBranch);
          setTempBranch(finalBranch);
          localStorage.setItem('github_branch', finalBranch);

          // 4. AutoSync logic
          if (cfg.githubAutoSync !== undefined) {
            setGithubAutoSync(cfg.githubAutoSync);
            setTempAutoSync(cfg.githubAutoSync);
            localStorage.setItem('github_autosync', cfg.githubAutoSync ? 'true' : 'false');
          }

          // Auto pull templates from GitHub if token is set
          if (finalToken && finalToken.trim()) {
            await syncPullFromGitHub(false);
          }
        }
      } catch (err) {
        console.warn('Could not fetch central github config from server (using local config):', err);
      }
    };
    loadCentralGithubConfig();
  }, []);

  const saveGithubSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanPat = tempPat.trim();
    const cleanRepo = (tempRepo || 'neotechspotify/Web-Parsing-NCI').trim();
    const cleanBranch = (tempBranch || 'main').trim();

    setGithubToken(cleanPat);
    setGithubRepo(cleanRepo);
    setGithubBranch(cleanBranch);
    setGithubAutoSync(tempAutoSync);

    localStorage.setItem('github_pat', cleanPat);
    localStorage.setItem('github_repo', cleanRepo);
    localStorage.setItem('github_branch', cleanBranch);
    localStorage.setItem('github_autosync', tempAutoSync ? 'true' : 'false');
    setShowGithubModal(false);

    window.dispatchEvent(new CustomEvent('github_config_changed', {
      detail: { token: cleanPat, repo: cleanRepo, branch: cleanBranch, autoSync: tempAutoSync }
    }));

    try {
      await fetch('/api/github-config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          githubToken: cleanPat,
          githubRepo: cleanRepo,
          githubBranch: cleanBranch,
          githubAutoSync: tempAutoSync
        })
      });
      setGithubSyncStatus({
        loading: false,
        type: 'success',
        message: 'Konfigurasi GitHub Sync berhasil disimpan secara terpusat di server!'
      });
    } catch (err) {
      console.error('Failed to save github config to server:', err);
      setGithubSyncStatus({
        loading: false,
        type: 'success',
        message: 'Konfigurasi tersimpan lokal.'
      });
    }
  };

  const list = templates[selectedInstansi] || [];
  const filteredTemplates = list.filter((t) => t.toLowerCase().includes(searchQuery.toLowerCase()));

  // Commit template directly to GitHub REST API
  const commitTemplateToGitHub = async (instansi: string, filename: string, content: string, customMsg?: string) => {
    const pat = githubToken.trim();
    const repoRaw = githubRepo.trim();
    if (!pat || !repoRaw) {
      setGithubSyncStatus({
        loading: false,
        type: 'error',
        message: 'GitHub Sync belum dikonfigurasi. Silakan isi Personal Access Token & Repo Name.'
      });
      return false;
    }

    const cleanRepo = repoRaw.replace('https://github.com/', '').replace('.git', '').trim();
    const targetBranch = githubBranch.trim() || 'main';
    const cleanName = filename.endsWith('.txt') ? filename : `${filename}.txt`;
    const targetPath = `templates/${instansi.toLowerCase()}/${cleanName}`;

    setGithubSyncStatus({ loading: true, type: null, message: `Mengirim ${targetPath} ke GitHub...` });

    // Function to retrieve latest remote SHA with full fallback (contents API + git tree API)
    const fetchLatestTemplateSha = async (): Promise<string | undefined> => {
      // 1. Try contents endpoint directly
      try {
        const getRes = await fetch(
          `https://api.github.com/repos/${cleanRepo}/contents/${targetPath}?ref=${encodeURIComponent(targetBranch)}`,
          {
            cache: 'no-store',
            headers: {
              'Authorization': `Bearer ${pat}`,
              'Accept': 'application/vnd.github.v3+json',
              'Cache-Control': 'no-cache, no-store, must-revalidate',
              'Pragma': 'no-cache'
            }
          }
        );

        if (getRes.status === 401) {
          throw new Error('Token GitHub (PAT) tidak valid atau sudah kedaluwarsa (Bad credentials). Silakan perbarui Token di menu GitHub Settings.');
        }

        if (getRes.status === 403) {
          const errData = await getRes.json().catch(() => ({}));
          throw new Error(errData.message || 'Akses ditolak (HTTP 403). Pastikan Token memiliki izin Read & Write ke repositori.');
        }

        if (getRes.status === 404) {
          // File does not exist yet on this branch -> safe to create as new file
          return undefined;
        }

        if (getRes.ok) {
          const getData = await getRes.json();
          if (getData && getData.sha) {
            return getData.sha;
          }
        }
      } catch (err: any) {
        if (err.message && (err.message.includes('Bad credentials') || err.message.includes('HTTP 403'))) {
          throw err;
        }
        console.warn('[GitHub Template Sync] contents API query failed, trying tree fallback:', err);
      }

      // 2. Fallback: Query Git Tree API for targetBranch to find file blob SHA directly
      try {
        const treeRes = await fetch(
          `https://api.github.com/repos/${cleanRepo}/git/trees/${encodeURIComponent(targetBranch)}?recursive=1`,
          {
            cache: 'no-store',
            headers: {
              'Authorization': `Bearer ${pat}`,
              'Accept': 'application/vnd.github.v3+json',
              'Cache-Control': 'no-cache, no-store, must-revalidate'
            }
          }
        );
        if (treeRes.ok) {
          const treeData = await treeRes.json();
          if (Array.isArray(treeData.tree)) {
            const normalizedTargetPath = targetPath.replace(/^\/+/, '').toLowerCase();
            const match = treeData.tree.find((item: any) =>
              item && item.type === 'blob' && item.path && item.path.toLowerCase() === normalizedTargetPath
            );
            if (match && match.sha) {
              return match.sha;
            }
          }
        }
      } catch (treeErr) {
        console.warn('[GitHub Template Sync] tree query failed:', treeErr);
      }

      return undefined;
    };

    try {
      // 1. Encode UTF-8 content to Base64
      const utf8Bytes = new TextEncoder().encode(content);
      let binaryString = '';
      for (let i = 0; i < utf8Bytes.byteLength; i++) {
        binaryString += String.fromCharCode(utf8Bytes[i]);
      }
      const base64Content = btoa(binaryString);

      // 2. PUT request to commit file with auto-retry on SHA conflict
      let currentSha = await fetchLatestTemplateSha();
      let lastErrMsg = '';

      for (let attempt = 1; attempt <= 3; attempt++) {
        const putBody: any = {
          message: customMsg || `feat(template): sync ${targetPath} via Web UI`,
          content: base64Content,
          branch: targetBranch
        };
        if (currentSha) {
          putBody.sha = currentSha;
        }

        const putRes = await fetch(`https://api.github.com/repos/${cleanRepo}/contents/${targetPath}`, {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${pat}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(putBody)
        });

        const putData = await putRes.json().catch(() => ({}));
        if (putRes.ok) {
          const nowStr = new Date().toLocaleTimeString();
          setGithubSyncStatus({
            loading: false,
            type: 'success',
            message: `Berhasil sync template ${targetPath} ke GitHub pada ${nowStr}!`
          });
          return true;
        }

        let errMsg = putData.message || `HTTP ${putRes.status}`;
        lastErrMsg = errMsg;

        const isShaConflict =
          putRes.status === 409 ||
          putRes.status === 422 ||
          errMsg.toLowerCase().includes('does not match') ||
          errMsg.toLowerCase().includes('conflict') ||
          errMsg.toLowerCase().includes('sha');

        if (isShaConflict && attempt < 3) {
          console.warn(`[GitHub Template Sync] SHA conflict on attempt ${attempt} for ${targetPath}. Refetching fresh SHA and retrying...`);
          await new Promise(r => setTimeout(r, 500 * attempt));
          currentSha = await fetchLatestTemplateSha();
          continue;
        }

        if (errMsg.includes('Bad credentials')) {
          errMsg = 'Token GitHub (PAT) tidak valid atau sudah kedaluwarsa. Silakan perbarui Token di menu GitHub Settings.';
        } else if (errMsg.includes('Resource not accessible by personal access token')) {
          errMsg = 'Resource not accessible by personal access token. Token Anda tidak memiliki izin Write/Repo ke repository ini. Gunakan Personal Access Token Classic dengan centang "repo", atau jika Fine-grained token set Repository permissions -> Contents menjadi "Read and write".';
        } else if (errMsg.includes('"sha" wasn\'t supplied')) {
          errMsg = 'File sudah ada di repositori GitHub namun SHA file tidak dapat diverifikasi. Silakan periksa izin Token.';
        }
        throw new Error(errMsg);
      }

      throw new Error(lastErrMsg || 'Gagal sync ke GitHub setelah 3 kali percobaan');
    } catch (err: any) {
      let errMsg = err.message || 'Error';
      if (errMsg.includes('Bad credentials')) {
        errMsg = 'Token GitHub (PAT) tidak valid atau sudah kedaluwarsa. Silakan perbarui Token di menu GitHub Settings.';
      } else if (errMsg.includes('Resource not accessible by personal access token')) {
        errMsg = 'Resource not accessible by personal access token. Token Anda tidak memiliki izin Write/Repo.';
      } else if (errMsg.includes('"sha" wasn\'t supplied')) {
        errMsg = 'File sudah ada di repositori GitHub namun SHA file tidak dapat diverifikasi.';
      }
      setGithubSyncStatus({
        loading: false,
        type: 'error',
        message: `Gagal sync ke GitHub: ${errMsg}`
      });
      return false;
    }
  };

  // Delete template file from GitHub REST API
  const deleteTemplateFromGitHub = async (instansi: string, filename: string) => {
    const pat = githubToken.trim();
    const repoRaw = githubRepo.trim();
    if (!pat || !repoRaw) return false;

    const cleanRepo = repoRaw.replace('https://github.com/', '').replace('.git', '').trim();
    const targetBranch = githubBranch.trim() || 'main';
    const cleanName = filename.endsWith('.txt') ? filename : `${filename}.txt`;
    const targetPath = `templates/${instansi.toLowerCase()}/${cleanName}`;

    try {
      const getRes = await fetch(
        `https://api.github.com/repos/${cleanRepo}/contents/${targetPath}?ref=${encodeURIComponent(targetBranch)}&_nocache=${Date.now()}`,
        {
          cache: 'no-store',
          headers: {
            'Authorization': `Bearer ${pat}`,
            'Accept': 'application/vnd.github.v3+json',
            'Cache-Control': 'no-cache, no-store, must-revalidate',
            'Pragma': 'no-cache'
          }
        }
      );

      if (getRes.ok) {
        const getData = await getRes.json();
        const existingSha = getData.sha;

        await fetch(`https://api.github.com/repos/${cleanRepo}/contents/${targetPath}`, {
          method: 'DELETE',
          headers: {
            'Authorization': `Bearer ${pat}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            message: `chore(template): delete ${targetPath} via Web UI`,
            sha: existingSha,
            branch: targetBranch
          })
        });
        setGithubSyncStatus({
          loading: false,
          type: 'success',
          message: `Template ${targetPath} berhasil dihapus dari GitHub!`
        });
      }
    } catch (e) {
      console.error('Failed to delete template from GitHub:', e);
    }
  };

  const handlePreview = async (tName: string) => {
    try {
      const res = await fetch(`/api/templates/${encodeURIComponent(selectedInstansi)}/${encodeURIComponent(tName)}`);
      const data = await res.json();
      if (data && data.content) {
        setActiveTemplate({
          name: tName,
          instansi: selectedInstansi,
          content: data.content,
          formattedName: data.formattedName,
        });
        setEditedContent(data.content);
        setEditing(false);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleSaveChanges = async () => {
    if (!activeTemplate) return;
    setSaving(true);
    try {
      const res = await fetch(`/api/templates/${encodeURIComponent(activeTemplate.instansi)}/${encodeURIComponent(activeTemplate.name)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: editedContent }),
      });
      const data = await res.json();
      if (data.success) {
        setActiveTemplate((prev) => (prev ? { ...prev, content: editedContent } : null));
        setEditing(false);

        // Auto Sync or Push to GitHub if credentials set
        if (githubToken && githubRepo) {
          await commitTemplateToGitHub(activeTemplate.instansi, activeTemplate.name, editedContent);
        }
      }
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteTemplate = async () => {
    if (!activeTemplate) return;
    try {
      const res = await fetch(`/api/templates/${encodeURIComponent(activeTemplate.instansi)}/${encodeURIComponent(activeTemplate.name)}`, {
        method: 'DELETE',
      });
      const data = await res.json();
      if (data.success) {
        if (githubToken && githubRepo) {
          await deleteTemplateFromGitHub(activeTemplate.instansi, activeTemplate.name);
        }
        setActiveTemplate(null);
        setDeleting(false);
        fetchTemplates();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleCreateTemplate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setFormMessage(null);
    try {
      const res = await fetch('/api/templates/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          instansi: newInstansi,
          filename: newFilename,
          deskripsi: newDeskripsi,
          mitigasi: newMitigasi,
          analisa_awal: newAnalisaAwal,
          reputasi: newReputasi,
        }),
      });
      const data = await res.json();
      if (data.success) {
        let textMsg = data.message;
        // Auto commit to GitHub if Token & Repo are configured
        if (githubToken && githubRepo) {
          const synced = await commitTemplateToGitHub(
            newInstansi,
            data.cleanFilename || newFilename,
            data.content || '',
            `feat(template): add new template ${newInstansi}/${data.cleanFilename || newFilename}`
          );
          if (synced) {
            textMsg += ' & tersync langsung ke GitHub!';
          }
        }
        setFormMessage({ success: true, text: textMsg });
        setNewFilename('');
        setNewDeskripsi('');
        setNewMitigasi('');
        fetchTemplates();
      } else {
        setFormMessage({ success: false, text: data.error || 'Gagal membuat template' });
      }
    } catch (e: any) {
      setFormMessage({ success: false, text: e.message });
    } finally {
      setCreating(false);
    }
  };

  const isGithubConfigured = Boolean(githubToken.trim() && githubRepo.trim());

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -10 }}
      className="flex flex-col gap-6"
    >
      {/* GitHub Sync Header Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-lg flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className={`p-2 rounded-lg border shrink-0 ${isGithubConfigured ? 'bg-indigo-950/50 border-indigo-800/60 text-indigo-400' : 'bg-amber-950/40 border-amber-800/40 text-amber-400'}`}>
            <Github className="h-5 w-5" />
          </div>
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <h3 className="text-xs font-bold text-slate-200">GitHub Template Sync Engine</h3>
              {isGithubConfigured ? (
                <span className="flex items-center gap-1 text-[10px] font-bold text-emerald-400 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded-full">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  Connected
                </span>
              ) : (
                <span className="flex items-center gap-1 text-[10px] font-bold text-amber-400 bg-amber-950/60 border border-amber-800/60 px-2 py-0.5 rounded-full">
                  <AlertTriangle className="h-3 w-3" />
                  Sync Disconnected
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400 max-w-2xl leading-relaxed">
              Agar template baru (seperti <code className="text-indigo-400 bg-slate-950 px-1 py-0.5 rounded">templates/kemkes/*.txt</code>) tidak hilang saat server restart, hubungkan GitHub PAT. Setiap pembuatan/perubahan template akan langsung dipush ke repository.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 self-end md:self-center">
          {/* Admin Mode Toggle Button */}
          {isAdminUnlocked ? (
            <button
              id="btn-lock-admin-mode-templates"
              onClick={handleLockAdminMode}
              className="px-2.5 py-1.5 bg-emerald-950/80 hover:bg-emerald-900/80 text-emerald-300 border border-emerald-500/40 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all shadow"
              title="Lock Admin Mode (Melindungi GitHub Settings & Sync)"
            >
              <Unlock className="h-3.5 w-3.5 text-emerald-400" />
              <span>Admin Mode</span>
            </button>
          ) : (
            <button
              id="btn-unlock-admin-mode-templates"
              onClick={() => {
                setPendingAdminAction(null);
                setShowAdminPinModal(true);
              }}
              className="px-2.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-amber-300 border border-amber-500/30 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all shadow"
              title="Unlock Mode Admin untuk Akses Pengaturan GitHub & Sync"
            >
              <Lock className="h-3.5 w-3.5 text-amber-400" />
              <span>Admin Lock</span>
            </button>
          )}

          {isGithubConfigured && (
            <button
              onClick={() => {
                if (!isAdminUnlocked) {
                  setPendingAdminAction('pull_github');
                  setShowAdminPinModal(true);
                } else {
                  syncPullFromGitHub(true);
                }
              }}
              disabled={githubSyncStatus.loading}
              className="px-3 py-1.5 bg-emerald-950/80 border border-emerald-700/60 hover:bg-emerald-900/80 text-emerald-300 disabled:opacity-50 rounded-lg text-xs font-semibold transition-all flex items-center gap-1.5 shadow"
              title="Tarik (Pull) template & data terbaru dari GitHub ke server"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${githubSyncStatus.loading ? 'animate-spin' : ''}`} />
              Pull from GitHub
            </button>
          )}

          {activeTemplate && isGithubConfigured && (
            <button
              onClick={() => {
                if (!isAdminUnlocked) {
                  setPendingAdminAction('push_github');
                  setShowAdminPinModal(true);
                } else {
                  commitTemplateToGitHub(activeTemplate.instansi, activeTemplate.name, activeTemplate.content);
                }
              }}
              disabled={githubSyncStatus.loading}
              className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white rounded-lg text-xs font-semibold transition-all flex items-center gap-1.5 shadow"
              title="Push template ini langsung ke GitHub"
            >
              <CloudUpload className="h-3.5 w-3.5" />
              Push to GitHub
            </button>
          )}

          <button
            onClick={() => {
              if (!isAdminUnlocked) {
                setPendingAdminAction('github_settings');
                setShowAdminPinModal(true);
              } else {
                setTempPat(githubToken);
                setTempRepo(githubRepo);
                setTempBranch(githubBranch);
                setTempAutoSync(githubAutoSync);
                setShowGithubModal(true);
              }
            }}
            className="px-3 py-1.5 bg-slate-950 border border-slate-800 hover:bg-slate-800 text-slate-300 hover:text-white rounded-lg text-xs font-semibold transition-all flex items-center gap-1.5"
          >
            <Settings className="h-3.5 w-3.5 text-indigo-400" />
            GitHub Settings
          </button>
        </div>
      </div>

      {/* Sync status alert banner if active */}
      {githubSyncStatus.message && (
        <div
          className={`px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-2 ${
            githubSyncStatus.loading
              ? 'bg-indigo-950/40 border-indigo-800/40 text-indigo-300'
              : githubSyncStatus.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/40 text-emerald-300'
              : 'bg-rose-950/40 border-rose-800/40 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {githubSyncStatus.loading ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin text-indigo-400" />
            ) : githubSyncStatus.type === 'success' ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
            )}
            <span>{githubSyncStatus.message}</span>
          </div>
          <button
            onClick={() => setGithubSyncStatus({ loading: false, type: null, message: '' })}
            className="text-slate-400 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Main Grid: List & Editor */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* List & Search Side */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 shadow-lg">
          <div className="flex items-center gap-2 border-b border-slate-800 pb-3 justify-between">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-indigo-400" />
              <h2 className="text-sm font-semibold uppercase text-slate-300 tracking-wider">Templates Library</h2>
            </div>
            {/* Instansi Switcher */}
            <div className="flex bg-slate-950 p-1 rounded-md border border-slate-800">
              {instansiList.map((ins) => (
                <button
                  key={ins}
                  onClick={() => {
                    setSelectedInstansi(ins);
                    setActiveTemplate(null);
                    setSearchQuery('');
                  }}
                  className={`px-3 py-1 rounded-md text-[10px] font-bold tracking-wide uppercase transition-all ${
                    selectedInstansi === ins
                      ? 'bg-indigo-600 text-white shadow'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {ins}
                </button>
              ))}
            </div>
          </div>

          {/* Search Input */}
          <div className="relative">
            <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs focus:outline-none focus:ring-1 focus:ring-indigo-500 text-slate-200"
              placeholder="Search templates..."
            />
          </div>

          {/* Templates Items Scroll container */}
          <div className="flex-1 max-h-[300px] overflow-y-auto pr-1 flex flex-col gap-1.5 border border-slate-800/40 p-2 rounded-lg bg-slate-950/40">
            {loading ? (
              <p className="text-xs text-slate-500 text-center py-6">Loading templates...</p>
            ) : filteredTemplates.length === 0 ? (
              <p className="text-xs text-slate-500 text-center py-6">No matching templates found</p>
            ) : (
              filteredTemplates.map((tName) => {
                const isActive = activeTemplate?.name === tName;
                return (
                  <button
                    key={tName}
                    onClick={() => handlePreview(tName)}
                    className={`w-full px-3 py-2 text-left rounded-lg text-xs font-medium transition-all flex items-center justify-between border ${
                      isActive
                        ? 'bg-indigo-600 text-white border-indigo-500'
                        : 'bg-slate-900 border-transparent text-slate-300 hover:bg-slate-800/50 hover:text-white'
                    }`}
                  >
                    <span className="truncate pr-4">{tName.replace(/[_\-]+/g, ' ')}</span>
                    <ChevronIcon isActive={isActive} />
                  </button>
                );
              })
            )}
          </div>

          {/* Create Template Subform */}
          <div className="border-t border-slate-800 pt-4 flex flex-col gap-3">
            <h3 className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
              <PlusCircle className="h-4 w-4 text-indigo-400" />
              Create New Template
            </h3>
            <form onSubmit={handleCreateTemplate} className="flex flex-col gap-2.5">
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={newInstansi}
                  onChange={(e) => setNewInstansi(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-md px-2 py-1.5 text-xs text-slate-300 focus:outline-none"
                >
                  {instansiList.map((ins) => (
                    <option key={ins} value={ins}>
                      {ins.toUpperCase()}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  value={newFilename}
                  onChange={(e) => setNewFilename(e.target.value)}
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-md px-2 py-1.5 text-xs text-slate-200 focus:outline-none placeholder-slate-600"
                  placeholder="Filename (e.g. Malware_Scan)"
                />
              </div>

              <textarea
                value={newDeskripsi}
                onChange={(e) => setNewDeskripsi(e.target.value)}
                className="w-full h-12 bg-slate-950 border border-slate-800 rounded-md p-2 text-xs text-slate-200 focus:outline-none resize-none placeholder-slate-600"
                placeholder="Deskripsi Event placeholder value..."
              />

              {newInstansi === 'sophos' && (
                <>
                  <textarea
                    value={newAnalisaAwal}
                    onChange={(e) => setNewAnalisaAwal(e.target.value)}
                    className="w-full h-12 bg-slate-950 border border-slate-800 rounded-md p-2 text-xs text-slate-200 focus:outline-none resize-none placeholder-slate-600"
                    placeholder="Analisa Awal placeholder value..."
                  />

                  <input
                    type="text"
                    value={newReputasi}
                    onChange={(e) => setNewReputasi(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-md px-2 py-1.5 text-xs text-slate-200 focus:outline-none placeholder-slate-600"
                    placeholder="Reputasi (e.g. Malicious/Legitimate/-)"
                  />
                </>
              )}

              <textarea
                value={newMitigasi}
                onChange={(e) => setNewMitigasi(e.target.value)}
                className="w-full h-12 bg-slate-950 border border-slate-800 rounded-md p-2 text-xs text-slate-200 focus:outline-none resize-none placeholder-slate-600"
                placeholder="Mitigasi placeholder value..."
              />

              {formMessage && (
                <p className={`text-[10px] ${formMessage.success ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {formMessage.text}
                </p>
              )}

              <button
                type="submit"
                disabled={creating}
                className="py-1.5 px-3 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-[10px] font-bold text-white rounded-lg flex items-center justify-center gap-1.5 shadow"
              >
                <Plus className="h-3.5 w-3.5" />
                Generate & Sync Template
              </button>
            </form>
          </div>
        </div>

        {/* Editor & Preview Side */}
        <div className="lg:col-span-7 flex flex-col gap-4">
          {!activeTemplate ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col gap-4 text-center items-center justify-center min-h-[500px] shadow-lg">
              <div className="h-12 w-12 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center">
                <Eye className="h-5 w-5 text-slate-400" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-200">Template Viewer & Editor</h3>
                <p className="text-xs text-slate-400 max-w-sm mx-auto mt-2 leading-relaxed">
                  Select a template from the list to preview its exact text layout, edit placeholders directly on disk, or delete them safely.
                </p>
              </div>
            </div>
          ) : (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-lg flex flex-col h-full min-h-[500px]"
            >
              {/* Template Header Toolbar */}
              <div className="bg-slate-900 px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-4">
                <div>
                  <span className="text-[10px] font-bold tracking-wider uppercase text-indigo-400 bg-indigo-950/50 border border-indigo-900/40 px-2 py-0.5 rounded-md">
                    {activeTemplate.instansi}
                  </span>
                  <h3 className="text-xs font-bold text-slate-200 mt-1 truncate max-w-[200px] sm:max-w-md">
                    {activeTemplate.formattedName}
                  </h3>
                </div>

                <div className="flex gap-2 shrink-0">
                  <button
                    onClick={() => {
                      setActiveTab('manual');
                    }}
                    className="px-2.5 py-1 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white rounded-lg text-[10px] font-semibold text-indigo-400 transition-all flex items-center gap-1"
                    title="Use in manual report form"
                  >
                    <PlusCircle className="h-3.5 w-3.5" />
                    Use Template
                  </button>

                  {isGithubConfigured && (
                    <button
                      onClick={() => commitTemplateToGitHub(activeTemplate.instansi, activeTemplate.name, activeTemplate.content)}
                      disabled={githubSyncStatus.loading}
                      className="p-1.5 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-indigo-400 rounded-lg text-slate-300 transition-colors"
                      title="Push to GitHub"
                    >
                      <CloudUpload className="h-4 w-4 text-indigo-400" />
                    </button>
                  )}

                  {!editing ? (
                    <button
                      onClick={() => setEditing(true)}
                      className="p-1.5 bg-slate-950 border border-slate-800 hover:bg-slate-800 hover:text-white rounded-lg text-slate-300 transition-colors"
                      title="Edit Template text"
                    >
                      <Edit3 className="h-4 w-4 text-indigo-400" />
                    </button>
                  ) : (
                    <div className="flex gap-1">
                      <button
                        onClick={handleSaveChanges}
                        disabled={saving}
                        className="p-1.5 bg-emerald-600/20 border border-emerald-500/40 hover:bg-emerald-600 rounded-lg text-emerald-400 hover:text-white transition-colors flex items-center gap-1 text-[10px] font-bold"
                        title="Save & Push Changes"
                      >
                        <Check className="h-4 w-4" />
                        Save
                      </button>
                      <button
                        onClick={() => {
                          setEditing(false);
                          setEditedContent(activeTemplate.content);
                        }}
                        className="p-1.5 bg-rose-600/20 border border-rose-500/40 hover:bg-rose-600 rounded-lg text-rose-400 hover:text-white transition-colors"
                        title="Cancel Edit"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                  )}

                  {/* Delete template toggle */}
                  {!deleting ? (
                    <button
                      onClick={() => setDeleting(true)}
                      className="p-1.5 bg-slate-950 border border-slate-800 hover:bg-rose-950 hover:border-rose-900 rounded-lg text-slate-300 hover:text-rose-400 transition-colors"
                      title="Delete Template"
                    >
                      <Trash2 className="h-4 w-4 text-indigo-400 hover:text-rose-400" />
                    </button>
                  ) : (
                    <div className="flex bg-rose-950/20 border border-rose-800 p-0.5 rounded-lg items-center gap-1">
                      <span className="text-[9px] text-rose-400 font-bold px-2">Sure?</span>
                      <button
                        onClick={handleDeleteTemplate}
                        className="py-1 px-2 bg-rose-600 hover:bg-rose-500 text-[9px] font-bold text-white rounded"
                      >
                        Yes
                      </button>
                      <button
                        onClick={() => setDeleting(false)}
                        className="py-1 px-2 bg-slate-800 hover:bg-slate-700 text-[9px] font-bold text-slate-300 rounded"
                      >
                        No
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {/* Template Body display / Textarea */}
              <div className="p-4 flex-1 bg-slate-950 overflow-y-auto flex flex-col">
                {!editing && activeTemplate.content && (activeTemplate.content.includes('<table') || activeTemplate.content.includes('</table>')) && (
                  <div className="flex justify-end gap-1.5 border-b border-slate-800 pb-2 mb-2">
                    <button
                      type="button"
                      onClick={() => setTemplatePreviewMode('rendered')}
                      className={`px-3 py-1 rounded text-[9px] font-bold uppercase transition-all ${
                        templatePreviewMode === 'rendered'
                          ? 'bg-indigo-600 text-white'
                          : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Rendered
                    </button>
                    <button
                      type="button"
                      onClick={() => setTemplatePreviewMode('raw')}
                      className={`px-3 py-1 rounded text-[9px] font-bold uppercase transition-all ${
                        templatePreviewMode === 'raw'
                          ? 'bg-indigo-600 text-white'
                          : 'bg-slate-900 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Raw Template Code
                    </button>
                  </div>
                )}

                {editing ? (
                  <textarea
                    value={editedContent}
                    onChange={(e) => setEditedContent(e.target.value)}
                    className="w-full h-[400px] bg-slate-950 border-0 p-2 font-mono text-xs text-slate-200 focus:outline-none focus:ring-0 resize-none leading-relaxed"
                  />
                ) : (
                  templatePreviewMode === 'rendered' && (activeTemplate.content.includes('<table') || activeTemplate.content.includes('</table>')) ? (
                    <div 
                      className="text-xs text-slate-800 bg-white p-4 rounded border border-slate-200 select-text max-h-[400px] overflow-y-auto"
                      dangerouslySetInnerHTML={{ __html: activeTemplate.content }}
                    />
                  ) : (
                    <pre className="text-xs font-mono leading-relaxed whitespace-pre-wrap text-slate-300 p-2 select-text">
                      {activeTemplate.content}
                    </pre>
                  )
                )}
              </div>
            </motion.div>
          )}
        </div>
      </div>

      {/* GitHub Integration Modal */}
      {showGithubModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <motion.div
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            className="bg-slate-900 border border-slate-800 rounded-xl p-6 max-w-md w-full shadow-2xl flex flex-col gap-4"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Github className="h-5 w-5 text-indigo-400" />
                <h3 className="text-sm font-bold text-white">Konfigurasi GitHub Sync</h3>
              </div>
              <button
                onClick={() => setShowGithubModal(false)}
                className="text-slate-400 hover:text-white p-1"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={saveGithubSettings} className="flex flex-col gap-3 text-xs">
              {/* Test Connection Status Banner */}
              {testGithubStatus && (
                <div
                  className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
                    testGithubStatus.loading
                      ? 'bg-indigo-950/50 border-indigo-500/40 text-indigo-300'
                      : testGithubStatus.type === 'success'
                      ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300'
                      : 'bg-red-950/50 border-red-500/40 text-red-300'
                  }`}
                >
                  {testGithubStatus.loading ? (
                    <RefreshCw className="h-4 w-4 animate-spin shrink-0 mt-0.5" />
                  ) : testGithubStatus.type === 'success' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
                  ) : (
                    <AlertCircle className="h-4 w-4 shrink-0 text-red-400 mt-0.5" />
                  )}
                  <div className="flex-1 text-[11px] leading-relaxed">
                    <p className="font-semibold">{testGithubStatus.message}</p>
                  </div>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-300 font-semibold flex items-center gap-1">
                    GitHub Personal Access Token (PAT)
                  </label>
                  <a
                    href="https://github.com/settings/tokens/new?scopes=repo&description=Web-Parsing-NCI-Sync"
                    target="_blank"
                    rel="noreferrer"
                    className="text-[11px] text-indigo-400 hover:underline flex items-center gap-1"
                  >
                    Generate PAT Classic <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
                <div className="relative">
                  <input
                    type={showPat ? 'text' : 'password'}
                    value={tempPat}
                    onChange={(e) => {
                      setTempPat(e.target.value);
                      setTestGithubStatus(null);
                    }}
                    onBlur={() => {
                      if (tempPat) setTempPat(tempPat.trim());
                    }}
                    placeholder="ghp_xxxxxxxxxxxxxxxxxxxx atau github_pat_..."
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-3 pr-10 py-2 text-slate-200 font-mono focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPat(!showPat)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 p-1 rounded transition-colors"
                    title={showPat ? 'Sembunyikan Token' : 'Lihat Token'}
                  >
                    {showPat ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <div className="mt-1.5 p-2 bg-slate-950/80 border border-slate-800/80 rounded text-[10px] text-slate-400 space-y-1">
                  <p className="font-semibold text-slate-300">💡 Tips Menghindari Token Kedaluwarsa/Invalid:</p>
                  <ul className="list-disc list-inside space-y-0.5">
                    <li><b>PAT Classic (<code className="text-indigo-300">ghp_...</code> - Disarankan):</b> Pilih Expiration <span className="text-amber-300">No expiration</span> atau 90 hari, dan centang checkbox <code className="text-indigo-300">repo</code>.</li>
                    <li><b>Fine-Grained PAT (<code className="text-indigo-300">github_pat_...</code>):</b> Pastikan <i>Repository access</i> mengizinkan repo <code className="text-indigo-300">{tempRepo || 'neotechspotify/Web-Parsing-NCI'}</code> dan <i>Permissions &gt; Contents</i> diset <b>Read and write</b>.</li>
                  </ul>
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1">
                  Repository (username/repository)
                </label>
                <input
                  type="text"
                  value={tempRepo}
                  onChange={(e) => setTempRepo(e.target.value)}
                  placeholder="username/my-soc-repo"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:ring-1 focus:ring-indigo-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-semibold mb-1">
                  Target Branch
                </label>
                <input
                  type="text"
                  value={tempBranch}
                  onChange={(e) => setTempBranch(e.target.value)}
                  placeholder="main"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:ring-1 focus:ring-indigo-500 font-mono"
                />
              </div>

              <div className="flex items-center justify-between bg-slate-950 p-3 rounded-lg border border-slate-800">
                <div>
                  <p className="font-semibold text-slate-200">Auto-Sync to GitHub</p>
                  <p className="text-[10px] text-slate-400">Otomatis push saat template dibuat / diedit</p>
                </div>
                <input
                  type="checkbox"
                  checked={tempAutoSync}
                  onChange={(e) => setTempAutoSync(e.target.checked)}
                  className="h-4 w-4 accent-indigo-600 rounded cursor-pointer"
                />
              </div>

              <div className="flex items-center justify-between gap-2 mt-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={testGithubConnection}
                  disabled={testGithubStatus?.loading || !tempPat.trim()}
                  className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 border border-indigo-500/40 text-indigo-300 rounded-lg font-semibold flex items-center gap-1.5 disabled:opacity-50 transition-colors"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${testGithubStatus?.loading ? 'animate-spin' : ''}`} />
                  Test Koneksi Token
                </button>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setShowGithubModal(false)}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg font-semibold"
                  >
                    Batal
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg font-bold flex items-center gap-1.5"
                  >
                    <Check className="h-4 w-4" />
                    Simpan Konfigurasi
                  </button>
                </div>
              </div>
            </form>
          </motion.div>
        </div>
      )}

      {/* Admin Privacy Mode PIN Modal */}
      <AnimatePresence>
        {showAdminPinModal && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md">
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 10 }}
              className="bg-slate-900 border border-slate-700/80 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden"
            >
              {/* Header */}
              <div className="px-6 py-4 border-b border-slate-800 bg-slate-950/80 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 bg-amber-500/10 border border-amber-500/30 rounded-xl text-amber-400">
                    <ShieldCheck className="h-6 w-6" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                      Admin Privacy Mode
                    </h3>
                    <p className="text-xs text-slate-400">
                      Akses Terproteksi Mode Admin
                    </p>
                  </div>
                </div>
                <button
                  id="close-admin-pin-modal-app"
                  onClick={() => {
                    setShowAdminPinModal(false);
                    setAdminPinError('');
                    setAdminPinInput('');
                    setPendingAdminAction(null);
                  }}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>

              {/* Form Body */}
              <form onSubmit={handleVerifyAdminPin} className="p-6 space-y-4">
                <div className="p-3 bg-slate-950/60 border border-slate-800 rounded-xl text-xs text-slate-300 leading-relaxed space-y-1">
                  <p className="font-semibold text-amber-300 flex items-center gap-1.5">
                    <Lock className="h-3.5 w-3.5 text-amber-400" />
                    Akses Fitur GitHub Dibatasi Admin
                  </p>
                  <p className="text-[11px] text-slate-400">
                    Fitur <b className="text-slate-200">GitHub Settings</b>, <b className="text-slate-200">Pull from GitHub</b>, dan <b className="text-slate-200">Push to GitHub</b> hanya dapat diakses oleh Admin untuk keamanan repositori.
                  </p>
                </div>

                {adminPinError && (
                  <div className="p-3 bg-red-950/40 border border-red-500/40 rounded-xl text-xs text-red-300 flex items-center gap-2 animate-fade-in">
                    <AlertCircle className="h-4 w-4 shrink-0 text-red-400" />
                    <span>{adminPinError}</span>
                  </div>
                )}

                <div className="space-y-2">
                  <label className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <Key className="h-3.5 w-3.5 text-indigo-400" />
                    Masukkan PIN Admin:
                  </label>
                  <input
                    id="input-admin-pin-app"
                    type="password"
                    autoFocus
                    value={adminPinInput}
                    onChange={(e) => {
                      setAdminPinInput(e.target.value);
                      setAdminPinError('');
                    }}
                    placeholder="Masukkan Password Admin"
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-indigo-500 transition-all text-center tracking-widest"
                  />
                  <div className="flex items-center justify-between text-[11px] text-slate-500 pt-0.5">
                    <span>Akses khusus Admin / Penanggung Jawab Repositori</span>
                  </div>
                </div>

                <div className="pt-2 flex items-center justify-end gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setShowAdminPinModal(false);
                      setAdminPinError('');
                      setAdminPinInput('');
                      setPendingAdminAction(null);
                    }}
                    className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium text-xs rounded-xl transition-colors"
                  >
                    Batal
                  </button>
                  <button
                    type="submit"
                    className="px-5 py-2 bg-gradient-to-r from-amber-500 to-amber-600 hover:from-amber-400 hover:to-amber-500 text-slate-950 font-bold text-xs rounded-xl transition-all shadow-lg flex items-center gap-2"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    <span>Unlock Mode Admin</span>
                  </button>
                </div>
              </form>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

// ==========================================
// 4. DOCUMENTATION TAB
// ==========================================
function DocsTab() {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -10 }}
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 sm:p-8 shadow-xl flex flex-col gap-6"
    >
      <div className="flex items-center gap-2 border-b border-slate-800 pb-4">
        <HelpCircle className="h-5 w-5 text-indigo-400" />
        <h2 className="text-base font-bold text-white">Panduan Penggunaan Sistem</h2>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-8 text-slate-300 leading-relaxed text-xs">
        <div className="flex flex-col gap-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <span className="h-5 w-5 rounded bg-indigo-600 text-white flex items-center justify-center font-mono font-bold text-[10px]">1</span>
            Format & Cara Parsing Logs (.txt)
          </h3>
          <p>
            Parsing file report mendeteksi log aktivitas yang diekspor dari SIEM / QRadar dalam bentuk tab-separated values (.txt). Baris log dipisahkan berdasarkan karakter tab (<code className="bg-slate-950 px-1 py-0.5 rounded text-indigo-400 text-[10px] font-mono">\t</code>).
          </p>
          <p>
            Setiap baris logs mencakup minimal data-data penting: ID Event, Nama Analyst, ID Ticket, Tipe Event, Severity/Magnitude, Tanggal, Waktu Deteksi, dan IP Address asal (Source IP) serta IP Address tujuan (Destination IP).
          </p>
          <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 font-mono text-[10px] text-slate-400 flex flex-col gap-1">
            <span className="text-slate-500 font-bold border-b border-slate-800/60 pb-1 mb-1 block">Log TSV Structure:</span>
            <span>Index 0: Event ID</span>
            <span>Index 1: Analyst Name</span>
            <span>Index 2: Ticket ID</span>
            <span>Index 3: Event Type (Log Activity / Offensess)</span>
            <span>Index 7: Event Name (Mencocokkan nama template)</span>
            <span>Index 8: Magnitude</span>
            <span>Index 20: Source IP Address</span>
            <span>Index 22: Destination IP Address</span>
          </div>
        </div>

        <div className="flex flex-col gap-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <span className="h-5 w-5 rounded bg-indigo-600 text-white flex items-center justify-center font-mono font-bold text-[10px]">2</span>
            Mekanisme Placeholders Template
          </h3>
          <p>
            Setiap nama event yang terdeteksi di logs dicocokkan dengan file template teks di folder <code className="bg-slate-950 px-1 py-0.5 rounded text-indigo-400 text-[10px]">templates/{`{instansi}`}/*.txt</code>. Variabel di dalam template diapit oleh tanda kurung kurawal (<code className="bg-slate-950 px-1.5 py-0.5 rounded text-indigo-400 text-[10px]">{`{ }`}</code>).
          </p>
          <p>
            Sistem secara otomatis mengganti placeholders tersebut dengan nilai riil dari logs saat parsing selesai.
          </p>

          <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex flex-col gap-2">
            <h4 className="text-[10px] font-semibold text-slate-200">List Placeholder Variabel:</h4>
            <div className="grid grid-cols-2 gap-2 text-[10px] font-mono text-slate-400">
              <div>
                <p className="text-indigo-400">{`{event_name}`}</p>
                <p className="text-slate-500">Nama Event Utama</p>
              </div>
              <div>
                <p className="text-indigo-400">{`{severity}`}</p>
                <p className="text-slate-500">Skala Bahaya (Low/Med/High)</p>
              </div>
              <div>
                <p className="text-indigo-400">{`{sev_magnitude}`}</p>
                <p className="text-slate-500">Nilai Angka Magnitude</p>
              </div>
              <div>
                <p className="text-indigo-400">{`{tanggal} {waktu}`}</p>
                <p className="text-slate-500">Waktu Kejadian Terdeteksi</p>
              </div>
              <div>
                <p className="text-indigo-400">{`{src_ip}`}</p>
                <p className="text-slate-500">List IP Penyerang</p>
              </div>
              <div>
                <p className="text-indigo-400">{`{dst_ip}`}</p>
                <p className="text-slate-500">List IP Target Korban</p>
              </div>
            </div>
          </div>
        </div>

        <div className="flex flex-col gap-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <span className="h-5 w-5 rounded bg-indigo-600 text-white flex items-center justify-center font-mono font-bold text-[10px]">3</span>
            Konverter Offense XML ke Excel
          </h3>
          <p>
            Jika Anda mengupload file XML, sistem mendeteksi tag <code className="bg-slate-950 px-1 py-0.5 rounded text-indigo-400 text-[10px]">&lt;OffenseForm&gt;</code> dan mengekstrak rincian offense SIEM QRadar (ID, Magnitude, Kategori, Deskripsi, Penyerang, dsb.).
          </p>
          <p>
            Seluruh data offenses akan disusun ke dalam baris tabel terstruktur, lalu secara otomatis diekspor ke format dokumen spreadsheet <code className="bg-slate-950 px-1 py-0.5 rounded text-indigo-400 text-[10px]">.xlsx</code> yang rapi, siap diunduh untuk kebutuhan reporting serah terima shift kerja.
          </p>
        </div>

        <div className="flex flex-col gap-4">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <span className="h-5 w-5 rounded bg-indigo-600 text-white flex items-center justify-center font-mono font-bold text-[10px]">4</span>
            Laporan Ringkasan WhatsApp (WA)
          </h3>
          <p>
            Selain file detail event individu, sistem parsing logs secara otomatis membuat laporan WhatsApp harian berdasarkan template <code className="bg-slate-950 px-1 py-0.5 rounded text-indigo-400 text-[10px]">wa_template_*.txt</code>.
          </p>
          <p>
            Laporan ini berisi ringkasan statistik jumlah kejadian offenses dan log activity selama shift kerja berlangsung, yang dapat langsung disalin dari console hasil parsing logs untuk diteruskan ke grup koordinasi instansi terkait.
          </p>
        </div>
      </div>
    </motion.div>
  );
}

// Mini Helpers
function ChevronIcon({ isActive }: { isActive: boolean }) {
  return (
    <svg
      className={`h-4 w-4 shrink-0 transition-transform duration-200 ${isActive ? 'rotate-90 text-white' : 'text-slate-500 hover:text-slate-300'}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
    >
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );
}
