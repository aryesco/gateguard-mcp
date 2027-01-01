"use client";

import { useEffect, useRef, useState } from "react";
import Editor, { DiffEditor, loader, type Monaco } from "@monaco-editor/react";
import type * as monacoEditor from "monaco-editor";
import { detectMonacoLanguage, type WorkspaceFinding } from "@/lib/workspaceClient";
import { useTheme } from "./ThemeProvider";

let monacoConfigured = false;
function ensureLocalMonacoLoader() {
  if (!monacoConfigured && typeof window !== "undefined") {
    // Self-hosted Monaco dari /public/vs ? bebas CDN & patuh CSP 'self'
    loader.config({ paths: { vs: `${window.location.origin}/vs` } });
    monacoConfigured = true;
  }
}

export interface MonacoCodePaneProps {
  mode: "editor" | "diff";
  filePath: string;
  value: string;
  diffOriginal?: string;
  diffModified?: string;
  findings: WorkspaceFinding[];
  focusLine?: number | null;
  focusNonce?: number;
  onChange: (nextValue: string) => void;
}

export function MonacoCodePane({
  mode,
  filePath,
  value,
  diffOriginal,
  diffModified,
  findings,
  focusLine,
  focusNonce,
  onChange,
}: MonacoCodePaneProps) {
  ensureLocalMonacoLoader();

  const { theme } = useTheme();
  const monacoTheme = theme === "light" ? "vs" : "vs-dark";
  const language = detectMonacoLanguage(filePath);

  const editorRef = useRef<monacoEditor.editor.IStandaloneCodeEditor | null>(null);
  const diffEditorRef = useRef<monacoEditor.editor.IStandaloneDiffEditor | null>(null);
  const monacoRef = useRef<Monaco | null>(null);
  const [editorMountTick, setEditorMountTick] = useState(0);

  // Bersihkan referensi editor lama saat berpindah mode
  useEffect(() => {
    if (mode === "diff") {
      editorRef.current = null;
    }
  }, [mode]);

  // Dispose model DiffEditor dengan urutan aman agar bebas memory leak maupun crash dispose
  useEffect(() => {
    if (mode !== "diff") return;
    return () => {
      const diffEd = diffEditorRef.current;
      diffEditorRef.current = null;
      if (!diffEd) return;
      try {
        const models = diffEd.getModel();
        diffEd.setModel(null);
        queueMicrotask(() => {
          if (models?.original && !models.original.isDisposed()) {
            models.original.dispose();
          }
          if (models?.modified && !models.modified.isDisposed()) {
            models.modified.dispose();
          }
        });
      } catch {
        // Abaikan jika widget sudah di-dispose terlebih dahulu oleh Monaco
      }
    };
  }, [mode, filePath]);

  // Sinkronkan squiggly markers celah keamanan pada baris yang ditemukan
  useEffect(() => {
    const monaco = monacoRef.current;
    const editor = editorRef.current;
    if (!monaco || !editor || mode !== "editor") return;

    const model = editor.getModel();
    if (!model || model.isDisposed()) return;

    const lineCount = model.getLineCount();
    const markers: monacoEditor.editor.IMarkerData[] = findings
      .filter((f) => f.location?.file === filePath)
      .map((f) => {
        const startLine = Math.min(Math.max(1, f.location?.lineStart ?? 1), lineCount);
        const endLine = Math.min(
          Math.max(startLine, f.location?.lineEnd ?? startLine),
          lineCount
        );
        const maxCol = Math.max(1, model.getLineMaxColumn(endLine));
        const severity =
          f.severity === "critical" || f.severity === "high"
            ? monaco.MarkerSeverity.Error
            : f.severity === "medium"
              ? monaco.MarkerSeverity.Warning
              : monaco.MarkerSeverity.Info;

        return {
          severity,
          startLineNumber: startLine,
          startColumn: 1,
          endLineNumber: endLine,
          endColumn: maxCol,
          message: `[${f.ruleId}] ${f.title}\nFix: ${f.remediation}`,
          source: "GateGuard",
        };
      });

    monaco.editor.setModelMarkers(model, "gateguard", markers);
  }, [filePath, findings, value, mode, editorMountTick]);

  // Lompat ke baris temuan saat user mengklik temuan
  useEffect(() => {
    const editor = editorRef.current;
    if (!editor || mode !== "editor" || !focusLine) return;
    const model = editor.getModel();
    if (!model || model.isDisposed()) return;
    const safeLine = Math.min(Math.max(1, focusLine), model.getLineCount());
    editor.revealLineInCenter(safeLine);
    editor.setPosition({ lineNumber: safeLine, column: 1 });
    editor.focus();
  }, [focusLine, focusNonce, filePath, mode, editorMountTick]);

  if (mode === "diff") {
    return (
      <DiffEditor
        key={`diff:${filePath}`}
        height="100%"
        language={language}
        theme={monacoTheme}
        original={diffOriginal ?? value}
        modified={diffModified ?? value}
        keepCurrentOriginalModel
        keepCurrentModifiedModel
        onMount={(diffEditor) => {
          diffEditorRef.current = diffEditor;
        }}
        options={{
          readOnly: true,
          renderSideBySide: true,
          minimap: { enabled: false },
          fontSize: 13,
          fontFamily: "var(--font-jetbrains-mono), ui-monospace, SFMono-Regular, monospace",
          scrollBeyondLastLine: false,
          automaticLayout: true,
          wordWrap: "on",
        }}
      />
    );
  }

  return (
    <Editor
      saveViewState={false}
      height="100%"
      path={filePath}
      language={language}
      theme={monacoTheme}
      value={value}
      onChange={(next) => onChange(next ?? "")}
      onMount={(editor, monaco) => {
        editorRef.current = editor;
        monacoRef.current = monaco;
        setEditorMountTick((n) => n + 1);
      }}
      options={{
        minimap: { enabled: false },
        fontSize: 13,
        fontFamily: "var(--font-jetbrains-mono), ui-monospace, SFMono-Regular, monospace",
        lineNumbers: "on",
        scrollBeyondLastLine: false,
        automaticLayout: true,
        tabSize: 2,
        wordWrap: "on",
        padding: { top: 10, bottom: 10 },
      }}
    />
  );
}
