'use client';

import Link from 'next/link';
import { useAuth, useClerk } from '@clerk/nextjs';
import { useEffect, useRef, useState } from 'react';
import { ShieldCheck, ArrowRight, CheckCircle, Play, Pause } from 'lucide-react';

const stages = [
  { name: 'Scan', body: 'Eight agents read IAM, S3, EC2, VPCs, security groups, RDS, Lambda and CloudTrail in parallel. Read only.' },
  { name: 'Report', body: 'Each finding becomes one line naming the resource and the one tool that fixes it.' },
  { name: 'Approve', body: 'You approve all of it, some of it, or stop. No answer in 30 minutes and the scan aborts.' },
  { name: 'Fix', body: 'Code parses the report into tool calls. No model runs in this step.' },
  { name: 'Verify', body: 'Every fixed resource is audited again before the scan is called secure.' },
];

// Real lines from the recorded demo run (frontend/public/demo_run.json, SCAN-DEMO0001)
const report = [
  { sev: 'CRITICAL', res: 'dev-intern', tool: 'restrict_iam_user', result: 'AdministratorAccess swapped for ReadOnlyAccess' },
  { sev: 'CRITICAL', res: 'demo-orders-db', tool: 'remediate_rds_public_access', result: 'Public access disabled' },
  { sev: 'HIGH', res: 'sg-0demo00000000001', tool: 'revoke_security_group_ingress', result: 'Port 22 rule revoked' },
  { sev: 'HIGH', res: 'i-0demo00000000001', tool: 'stop_instance', result: 'Stopped as a quarantine', quarantine: true },
];

const safeguards = [
  { title: 'Nothing changes without your yes', body: 'The approval gate is enforced in code, not in a prompt. A scan nobody approves aborts after 30 minutes.' },
  { title: 'Protected users stay untouched', body: 'The IAM user Remedi runs as is always protected, plus any users you add to the list.' },
  { title: 'Least-privilege access', body: 'A CloudFormation stack creates the one IAM user Remedi uses. Delete the stack to revoke it.' },
  { title: 'Keys encrypted, then gone', body: 'AWS keys are encrypted at rest and purged after 30 idle minutes or when you sign out.' },
  { title: 'Every fix is re-checked', body: 'A verifier re-audits each fixed resource and only calls the scan secure if the problem is gone.' },
];

const limits = [
  { title: 'One region', body: 'It scans the region you connect. Resources in other regions are not checked yet.' },
  { title: 'Quarantine, not re-encrypt', body: 'An EC2 instance with an unencrypted root volume is stopped, not rebuilt. Re-encrypting it is a manual step.' },
  { title: 'No rollback', body: 'Fixes are real changes. Stopped instances and revoked rules stay that way until you undo them in AWS.' },
  { title: 'Three scans a day', body: 'Per connected account, free.' },
];

const GITHUB = 'https://github.com/glenlouis8/remedi';

export default function HomePage() {
  const { isSignedIn } = useAuth();
  const { signOut } = useClerk();
  const primaryHref = isSignedIn ? '/dashboard' : '/sign-up';
  const primaryLabel = isSignedIn ? 'Go to dashboard' : 'Scan my AWS account';

  return (
    <>
      <style>{`
        .font-display { font-family: var(--font-geologica), sans-serif; }
        .font-mono-code { font-family: var(--font-jetbrains-mono), monospace; }
        .fade-up { animation: fadeup 0.6s ease both; }
        @keyframes fadeup {
          from { opacity: 0; transform: translateY(16px); }
          to   { opacity: 1; transform: translateY(0); }
        }
        @media (prefers-reduced-motion: reduce) { .fade-up { animation: none; } }
      `}</style>

      <div className="min-h-screen bg-[#09090b] text-white flex flex-col font-display">

        {/* Nav */}
        <nav className="relative z-10 flex items-center justify-between px-4 sm:px-8 py-5 border-b border-white/5">
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 rounded-lg bg-white/5 border border-white/15 flex items-center justify-center">
              <ShieldCheck size={15} className="text-white" />
            </div>
            <span className="font-semibold tracking-tight text-white">Remedi</span>
            <span className="text-xs font-medium px-1.5 py-0.5 rounded-full border font-mono-code" style={{ color: '#f59e0b', borderColor: 'rgba(245,158,11,0.25)', background: 'rgba(245,158,11,0.08)' }}>beta</span>
          </div>
          <div className="flex items-center gap-3 sm:gap-6">
            <Link href="/about" className="hidden sm:block text-sm text-slate-400 hover:text-white transition-colors">About</Link>
            <a href={GITHUB} className="hidden sm:block text-sm text-slate-400 hover:text-white transition-colors">GitHub</a>
            {isSignedIn ? (
              <>
                <Link href="/dashboard" className="text-sm bg-white hover:bg-slate-200 text-[#09090b] font-semibold px-4 py-2 rounded-lg transition-colors">
                  Dashboard
                </Link>
                <button onClick={() => signOut({ redirectUrl: '/' })} className="hidden sm:block text-sm text-slate-400 hover:text-white transition-colors">
                  Sign out
                </button>
              </>
            ) : (
              <>
                <Link href="/sign-in" className="text-sm text-slate-400 hover:text-white transition-colors">Sign in</Link>
                <Link href="/sign-up" className="text-sm bg-white hover:bg-slate-200 text-[#09090b] font-semibold px-4 py-2 rounded-lg transition-colors">
                  Scan my AWS account
                </Link>
              </>
            )}
          </div>
        </nav>

        <main className="relative z-10 flex flex-col items-center flex-1 px-6">

          {/* Hero */}
          <div className="text-center pt-24 pb-16 max-w-3xl fade-up">
            <h1 className="text-4xl sm:text-6xl font-semibold tracking-tight leading-[1.08] mb-6 text-white [text-wrap:balance]">
              Your AWS account has vulnerabilities. <span className="text-slate-400">Remedi fixes them.</span>
            </h1>
            <p className="text-slate-400 text-lg mb-10 leading-relaxed max-w-xl mx-auto">
              Eight agents check your account against the CIS AWS Foundations Benchmark. Nothing changes until you approve the fixes.
            </p>
            <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
              <Link
                href={primaryHref}
                className="inline-flex items-center gap-2 bg-white hover:bg-slate-200 text-[#09090b] font-semibold px-6 py-3 rounded-xl transition-colors"
              >
                {primaryLabel} <ArrowRight size={16} />
              </Link>
              <Link
                href="/demo"
                className="inline-flex items-center gap-2 text-sm font-medium text-slate-200 border border-white/15 hover:border-white/30 hover:bg-white/5 px-5 py-3 rounded-xl transition-colors"
              >
                <Play size={13} className="fill-current" /> Try the demo
              </Link>
            </div>
            <p className="mt-4 text-xs text-slate-400">The demo needs no signup and no AWS keys.</p>
          </div>

          {/* Measured numbers */}
          <dl className="flex items-start justify-center gap-10 mb-16 text-center">
            {[
              { value: '8', label: 'services checked' },
              { value: '21.4 s', label: 'to a report, demo run' },
              { value: '~$0.02', label: 'model cost per scan' },
            ].map(({ value, label }) => (
              <div key={label} className="flex flex-col-reverse">
                <dt className="text-xs text-slate-400 mt-1">{label}</dt>
                <dd className="text-2xl font-medium text-white font-mono-code">{value}</dd>
              </div>
            ))}
          </dl>

          {/* Launch video */}
          <div className="w-full max-w-3xl mb-24">
            <LaunchVideo />
            <p className="text-center mt-3 text-xs text-slate-400">21 seconds, a real run against the simulated demo account</p>
          </div>

          {/* The approval gate, from the real run */}
          <section className="w-full max-w-3xl mb-24" aria-labelledby="gate-h">
            <h2 id="gate-h" className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">It stops and asks first</h2>
            <p className="text-slate-400 mt-3 mb-8 max-w-xl">This is the report from the demo run, as it waited at the gate. Each line names one resource and the one tool that fixes it.</p>
            <div className="bg-[#111116] border border-white/10 rounded-xl overflow-hidden">
              <div className="flex flex-wrap justify-between gap-2 px-5 py-3 border-b border-white/5 text-xs font-mono-code text-slate-400">
                <span>SCAN-DEMO0001, safety gate</span>
                <span>9 fixes on 8 resources</span>
              </div>
              <ul className="divide-y divide-white/5">
                {report.map(r => (
                  <li key={r.tool} className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-1 sm:gap-6 px-5 py-4">
                    <div className="min-w-0">
                      <p className="text-sm text-white break-words">
                        <span className={`font-mono-code text-xs mr-2 ${r.sev === 'CRITICAL' ? 'text-red-400' : 'text-orange-300'}`}>{r.sev}</span>
                        {r.res}
                      </p>
                      <p className="text-xs font-mono-code text-slate-400 mt-1 break-words">{r.tool}</p>
                    </div>
                    <p className={`text-sm ${r.quarantine ? 'text-amber-300' : 'text-slate-200'}`}>
                      {r.result}{r.quarantine ? '. Root re-encryption is manual.' : ', verified'}
                    </p>
                  </li>
                ))}
              </ul>
              <div className="flex flex-wrap justify-between gap-2 px-5 py-3 border-t border-white/5 text-xs text-slate-400">
                <span>Plus 5 more fixes: S3, VPC flow logs, IMDSv2, Lambda role, CloudTrail.</span>
                <span className="text-amber-300">Nothing runs until you approve.</span>
              </div>
            </div>
          </section>

          {/* How a scan runs */}
          <section className="w-full max-w-3xl mb-24" aria-labelledby="how-h">
            <h2 id="how-h" className="text-2xl sm:text-3xl font-semibold tracking-tight text-white mb-8">How a scan runs</h2>
            <ol className="border-t border-white/10">
              {stages.map(({ name, body }) => (
                <li key={name} className="grid grid-cols-1 sm:grid-cols-[140px_minmax(0,1fr)] gap-1 sm:gap-6 py-4 border-b border-white/5">
                  <h3 className={`font-medium ${name === 'Approve' ? 'text-amber-300' : 'text-white'}`}>{name}</h3>
                  <p className="text-slate-400 text-sm leading-relaxed">{body}</p>
                </li>
              ))}
            </ol>
          </section>

          {/* Safeguards */}
          <section className="w-full max-w-3xl mb-24" aria-labelledby="safe-h">
            <h2 id="safe-h" className="text-2xl sm:text-3xl font-semibold tracking-tight text-white mb-8">Why it&apos;s safe to point at your account</h2>
            <div className="bg-[#111116] border border-white/10 rounded-xl divide-y divide-white/5">
              {safeguards.map(({ title, body }) => (
                <div key={title} className="flex items-start gap-4 px-6 py-5">
                  <CheckCircle size={16} className="text-slate-300 shrink-0 mt-0.5" />
                  <div>
                    <h3 className="font-medium text-white text-sm">{title}</h3>
                    <p className="text-slate-400 text-sm leading-relaxed mt-1">{body}</p>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Limits */}
          <section className="w-full max-w-3xl mb-24" aria-labelledby="limits-h">
            <h2 id="limits-h" className="text-2xl sm:text-3xl font-semibold tracking-tight text-white mb-8">What it doesn&apos;t do yet</h2>
            <ul className="border-t border-white/10">
              {limits.map(({ title, body }) => (
                <li key={title} className="grid grid-cols-1 sm:grid-cols-[220px_minmax(0,1fr)] gap-1 sm:gap-6 py-4 border-b border-white/5">
                  <h3 className="font-medium text-white text-sm">{title}</h3>
                  <p className="text-slate-400 text-sm leading-relaxed">{body}</p>
                </li>
              ))}
            </ul>
          </section>

          {/* Close */}
          <section className="text-center mb-20 max-w-xl" aria-labelledby="close-h">
            <h2 id="close-h" className="text-3xl font-semibold tracking-tight text-white mb-4">Your report in about 20 seconds</h2>
            <p className="text-slate-400 text-sm mb-8">Free, three scans a day. Delete the CloudFormation stack to revoke access.</p>
            <Link
              href={primaryHref}
              className="inline-flex items-center gap-2 bg-white hover:bg-slate-200 text-[#09090b] font-semibold px-8 py-3.5 rounded-xl transition-colors"
            >
              {primaryLabel} <ArrowRight size={16} />
            </Link>
            <p className="mt-4 text-xs text-slate-400">
              Just looking?{' '}
              <Link href="/demo" className="text-slate-200 hover:text-white underline underline-offset-2 transition-colors">
                Watch a demo scan
              </Link>
            </p>
          </section>

          {/* Builder */}
          <div className="w-full max-w-3xl mb-20 flex flex-col sm:flex-row items-center gap-4 border-t border-white/10 pt-8">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/glen.jpg" alt="" className="w-10 h-10 rounded-full object-cover" />
            <p className="text-sm text-slate-400 text-center sm:text-left flex-1">
              Built and run by <Link href="/developer" className="text-white hover:underline underline-offset-2">Glen Louis</Link>, one engineer.
              The code, architecture and cost breakdown are public.
            </p>
            <a href={GITHUB} className="text-sm text-slate-200 border border-white/15 hover:border-white/30 hover:bg-white/5 px-4 py-2 rounded-lg transition-colors">
              Read the code
            </a>
          </div>

        </main>

        <footer className="relative z-10 border-t border-white/5 px-4 sm:px-8 py-6 flex flex-col sm:flex-row items-center gap-3 sm:justify-between text-xs text-slate-400">
          <span>© {new Date().getFullYear()} Remedi, built by Glen Louis</span>
          <div className="flex items-center gap-4">
            <Link href="/about" className="hover:text-white transition-colors">About</Link>
            <a href={GITHUB} className="hover:text-white transition-colors">GitHub</a>
            <Link href="/developer" className="hover:text-white transition-colors">Built by</Link>
          </div>
        </footer>
      </div>
    </>
  );
}

// Muted loop of a real run. Pausable (WCAG 2.2.2); with reduced motion it waits on the poster until played.
function LaunchVideo() {
  const ref = useRef<HTMLVideoElement>(null);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    // browsers only autoplay muted video; React doesn't always emit the muted attribute in server HTML
    el.muted = true;
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) el.play().catch(() => {});
  }, []);

  const toggle = () => {
    const el = ref.current;
    if (!el) return;
    if (el.paused) el.play().catch(() => {}); else el.pause();
  };

  return (
    <div className="relative bg-[#111116] border border-white/10 rounded-2xl overflow-hidden">
      <video
        ref={ref}
        src="/remedi-launch.mp4"
        poster="/remedi-launch-gate.jpg"
        muted
        loop
        playsInline
        preload="metadata"
        disablePictureInPicture
        onPlay={() => setPlaying(true)}
        onPause={() => setPlaying(false)}
        aria-label="Recording of a Remedi scan against the demo account: scan, report, approval, fix and verify"
        className="w-full aspect-video block"
      />
      <button
        type="button"
        onClick={toggle}
        aria-label={playing ? 'Pause video' : 'Play video'}
        className="absolute bottom-3 right-3 inline-flex items-center justify-center w-9 h-9 rounded-lg bg-black/60 border border-white/15 text-white hover:bg-black/80 focus-visible:outline focus-visible:outline-2 focus-visible:outline-amber-300 transition-colors"
      >
        {playing ? <Pause size={14} /> : <Play size={14} className="fill-current" />}
      </button>
    </div>
  );
}
