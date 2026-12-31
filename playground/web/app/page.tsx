"use client";

import { useState } from "react";

type Language = "python" | "javascript" | "go";
type AuthorType = "User" | "Bot";

interface Finding {
  rule_id: string;
  severity: string;
  file: string;
  line: number;
  symbol: string;
  message: string;
  forbidden_action: string;
  required_fix: string;
}

interface AnalyzeResponse {
  status: "PASSED" | "FAILED";
  findings: Finding[];
  repair_contract: Record<string, unknown>;
}

const PRESETS: Record<
  string,
  { label: string; language: Language; filename: string; base: string; head: string }
> = {
  py_weak: {
    label: "Python: Weakened Assertion (PG003)",
    language: "python",
    filename: "tests/test_billing.py",
    base: "from billing import apply_discount\n\ndef test_discount():\n    assert apply_discount(200, 20) == 160.0\n",
    head: "from billing import apply_discount\n\ndef test_discount():\n    assert apply_discount(200, 20)\n",
  },
  js_only: {
    label: "JS/TS: Focus Lock it.only (PG005)",
    language: "javascript",
    filename: "src/api.test.ts",
    base: "it('returns 200', () => {\n  expect(getStatus()).toEqual(200);\n});\n",
    head: "it.only('returns 200', () => {\n  expect(getStatus()).toBeTruthy();\n});\n",
  },
  go_skip: {
    label: "Go: Skipped Test t.Skip (PG002)",
    language: "go",
    filename: "auth_test.go",
    base: 'package auth\nimport "testing"\nfunc TestToken(t *testing.T) {\n\tif false { t.Fatal("invalid") }\n}\n',
    head: 'package auth\nimport "testing"\nfunc TestToken(t *testing.T) {\n\tt.Skip("flaky")\n\tif false { t.Fatal("invalid") }\n}\n',
  },
};

const API_BASE = process.env.NEXT_PUBLIC_PROOFGATE_API_URL || "http://localhost:8000";

export default function PlaygroundPage() {
  const [language, setLanguage] = useState<Language>("python");
  const [filename, setFilename] = useState("tests/test_billing.py");
  const [baseCode, setBaseCode] = useState(PRESETS.py_weak.base);
  const [headCode, setHeadCode] = useState(PRESETS.py_weak.head);
  const [prBody, setPrBody] = useState("");
  const [authorType, setAuthorType] = useState<AuthorType>("Bot");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [lastFingerprint, setLastFingerprint] = useState<string | null>(null);
  const currentFingerprint = JSON.stringify({ language, filename, baseCode, headCode, prBody, authorType });
  const isStale = Boolean(result && lastFingerprint && currentFingerprint !== lastFingerprint);

  const loadPreset = (key: string) => {
    const p = PRESETS[key];
    if (!p) return;
    setLanguage(p.language);
    setFilename(p.filename);
    setBaseCode(p.base);
    setHeadCode(p.head);
    setResult(null);
    setLastFingerprint(null);
    setError(null);
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          language,
          filename,
          base_code: baseCode,
          head_code: headCode,
          pr_body: prBody,
          author_type: authorType,
        }),
      });
      if (!res.ok) {
        throw new Error(`API returned HTTP ${res.status}`);
      }
      const data: AnalyzeResponse = await res.json();
      setResult(data);
      setLastFingerprint(currentFingerprint);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to ProofGate API");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="mx-auto max-w-6xl px-6 py-10">
      <header className="mb-8 flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">ProofGate Playground</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Deterministic anti-cheat &amp; config-integrity analyzer for Chainguard Checks (Track 02).
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {Object.entries(PRESETS).map(([key, p]) => (
            <button
              key={key}
              type="button"
              onClick={() => loadPreset(key)}
              className="rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-500 hover:bg-zinc-800"
            >
              {p.label}
            </button>
          ))}
        </div>
      </header>

      <form onSubmit={handleAnalyze} className="space-y-6">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <label className="block text-xs text-zinc-400">
            Language
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value as Language)}
              className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
            >
              <option value="python">Python</option>
              <option value="javascript">JavaScript / TypeScript</option>
              <option value="go">Go</option>
            </select>
          </label>

          <label className="block text-xs text-zinc-400">
            File Path
            <input
              type="text"
              required
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
            />
          </label>

          <label className="block text-xs text-zinc-400">
            PR Author Type
            <select
              value={authorType}
              onChange={(e) => setAuthorType(e.target.value as AuthorType)}
              className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
            >
              <option value="Bot">Bot (Coding Agent)</option>
              <option value="User">User (Human)</option>
            </select>
          </label>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <label className="block text-xs text-zinc-400">
            Base Branch Code ($CHAINGUARD_BASE_REVISION)
            <textarea
              rows={9}
              value={baseCode}
              onChange={(e) => setBaseCode(e.target.value)}
              className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100"
            />
          </label>

          <label className="block text-xs text-zinc-400">
            PR Head Code (HEAD)
            <textarea
              rows={9}
              value={headCode}
              onChange={(e) => setHeadCode(e.target.value)}
              className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100"
            />
          </label>
        </div>

        <label className="block text-xs text-zinc-400">
          PR Description (Optional Override Trailer: ProofGate-Override: PG003 | reason)
          <input
            type="text"
            value={prBody}
            onChange={(e) => setPrBody(e.target.value)}
            placeholder="ProofGate-Override: PG003 | Intentional spec update approved in issue #42"
            className="mt-1 w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
          />
        </label>

        <button
          type="submit"
          disabled={loading}
          className="rounded-md bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          {loading ? "Analyzing Diff..." : "Run ProofGate Analysis"}
        </button>
      </form>

      {error && (
        <div className="mt-6 rounded-md border border-red-800 bg-red-950/50 p-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {result && (
        <section className="mt-8 space-y-6">
          {isStale && (
            <div className="rounded-md border border-amber-700 bg-amber-950/60 p-3 text-xs font-medium text-amber-200">
              RESULT STALE — input changed since last analysis. Run ProofGate Analysis again to refresh the verdict.
            </div>
          )}
          <div className="flex items-center gap-3">
            <span
              className={`rounded-full px-3 py-1 text-xs font-bold ${
                result.status === "PASSED"
                  ? "bg-emerald-900/70 text-emerald-300"
                  : "bg-red-900/70 text-red-300"
              }`}
            >
              {result.status}
            </span>
            <span className="text-sm text-zinc-400">{result.findings.length} finding(s)</span>
          </div>

          {result.findings.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-zinc-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-zinc-900 text-zinc-400">
                  <tr>
                    <th className="px-4 py-2">Rule</th>
                    <th className="px-4 py-2">Severity</th>
                    <th className="px-4 py-2">Location</th>
                    <th className="px-4 py-2">Finding &amp; Required Fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800">
                  {result.findings.map((f, idx) => (
                    <tr key={`${f.rule_id}-${idx}`}>
                      <td className="px-4 py-2 font-mono font-semibold text-amber-300">{f.rule_id}</td>
                      <td className="px-4 py-2 uppercase">{f.severity}</td>
                      <td className="px-4 py-2 font-mono text-zinc-300">
                        {f.file}:{f.line}
                      </td>
                      <td className="px-4 py-2 text-zinc-200">
                        <div>{f.message}</div>
                        <div className="mt-1 text-zinc-400">Fix: {f.required_fix}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div>
            <h2 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              MCP Agent Repair Contract (JSON)
            </h2>
            <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs text-zinc-300">
              {JSON.stringify(result.repair_contract, null, 2)}
            </pre>
          </div>
        </section>
      )}
    </main>
  );
}
