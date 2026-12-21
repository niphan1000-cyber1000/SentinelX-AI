import { useState } from 'react';
import { Menu, RotateCcw, Search, ShieldCheck, Sparkles, X } from 'lucide-react';

export type NavSection =
  | 'overview'
  | 'firewall'
  | 'edr'
  | 'incidents'
  | 'ai'
  | 'architecture';

interface TopNavProps {
  activeSection: NavSection;
  onSelect: (section: NavSection) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onSearchSubmit: (q: string) => void;
  onDeepScan: () => void;
  onOpenReset: () => void;
  scanning: boolean;
}

const NAV_ITEMS: { id: NavSection; label: string }[] = [
  { id: 'overview', label: 'Command Center' },
  { id: 'incidents', label: 'Threat Intel' },
  { id: 'firewall', label: 'Firewall' },
  { id: 'edr', label: 'Assets & EDR' },
  { id: 'ai', label: 'AI Analyst' },
  { id: 'architecture', label: 'Reports & Plan' },
];

export function SentinelXShieldIcon() {
  return (
    <div className="flex h-7 w-7 items-center justify-center rounded-md bg-blue-600/20 text-blue-400 border border-blue-500/30 shrink-0">
      <ShieldCheck className="h-4 w-4 text-blue-400" strokeWidth={2.2} />
    </div>
  );
}

export function TopNav({
  activeSection,
  onSelect,
  searchQuery,
  onSearchChange,
  onSearchSubmit,
  onDeepScan,
  onOpenReset,
  scanning,
}: TopNavProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleSelect = (id: NavSection) => {
    onSelect(id);
    setMobileMenuOpen(false);
  };

  return (
    <header className="sticky top-0 z-30 border-b border-[#1E2532] bg-[#0E121A]/95 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-[1480px] items-center justify-between gap-4 px-4 sm:px-6">
        {/* Left: Brand + Primary Tabs */}
        <div className="flex items-center gap-6 min-w-0">
          <button
            type="button"
            onClick={() => handleSelect('overview')}
            className="flex items-center gap-2.5 shrink-0 whitespace-nowrap"
          >
            <SentinelXShieldIcon />
            <span className="font-display text-[17px] font-bold tracking-tight text-white">
              SentinelX <span className="text-blue-400">AI</span>
            </span>
          </button>

          <nav
            aria-label="เมนูหลัก SentinelX"
            className="hidden xl:flex items-center gap-1"
          >
            {NAV_ITEMS.map((item) => {
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelect(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#2563EB] text-white shadow-sm shadow-blue-900/40'
                      : 'text-slate-400 hover:bg-white/5 hover:text-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right: Search + Deep Scan CTA + Reset + Avatar */}
        <div className="flex items-center gap-2.5 shrink-0">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onSearchSubmit(searchQuery);
            }}
            className="relative hidden md:block w-[220px] lg:w-[250px]"
          >
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search IP, node, or alert..."
              aria-label="ค้นหา IP เครื่อง หรือการแจ้งเตือน"
              className="w-full rounded-md border border-[#232B3A] bg-[#0B0E14] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </form>

          <button
            type="button"
            onClick={onDeepScan}
            disabled={scanning}
            className="inline-flex items-center gap-1.5 rounded-md bg-gradient-to-r from-[#5B4BDB] to-[#7C3AED] px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm shadow-indigo-950/50 transition-opacity hover:opacity-95 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {scanning ? 'Scanning...' : 'Deep Scan'}
          </button>

          <button
            type="button"
            onClick={onOpenReset}
            title="รีเซ็ตข้อมูลตัวอย่าง"
            aria-label="รีเซ็ตข้อมูลตัวอย่าง"
            className="hidden sm:inline-flex items-center justify-center rounded-md border border-[#232B3A] bg-[#141923] p-1.5 text-slate-400 transition-colors hover:border-slate-600 hover:text-white shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>

          <img
            src="/src/assets/images/soc_analyst_avatar_1797834993994.jpg"
            alt="Niran Wattana — Lead SOC Analyst"
            referrerPolicy="no-referrer"
            className="hidden sm:block h-8 w-8 rounded-full border border-[#2A3346] object-cover shrink-0"
            onError={(e) => {
              (e.currentTarget as HTMLImageElement).style.display = 'none';
            }}
          />

          <button
            type="button"
            onClick={() => setMobileMenuOpen((o) => !o)}
            aria-label="เปิดหรือปิดเมนูนำทาง"
            className="inline-flex items-center justify-center rounded-md border border-[#232B3A] bg-[#141923] p-1.5 text-slate-300 hover:text-white xl:hidden"
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Collapsible mobile / tablet menu */}
      {mobileMenuOpen && (
        <div className="border-t border-[#1E2532] bg-[#0E121A] px-4 py-3 xl:hidden">
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
            {NAV_ITEMS.map((item) => {
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelect(item.id)}
                  className={`rounded-md px-3 py-2 text-left text-xs font-medium transition-colors ${
                    active
                      ? 'bg-[#2563EB] text-white'
                      : 'bg-[#141923] text-slate-300 hover:bg-[#1C2230] hover:text-white'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
          <div className="mt-3 flex items-center gap-2 sm:hidden">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                onSearchSubmit(searchQuery);
                setMobileMenuOpen(false);
              }}
              className="relative flex-1"
            >
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Search IP, node, or alert..."
                className="w-full rounded-md border border-[#232B3A] bg-[#0B0E14] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </form>
            <button
              type="button"
              onClick={() => {
                onOpenReset();
                setMobileMenuOpen(false);
              }}
              className="rounded-md border border-[#232B3A] bg-[#141923] px-3 py-1.5 text-xs text-slate-300"
            >
              รีเซ็ต
            </button>
          </div>
        </div>
      )}
    </header>
  );
}
