import { ClipboardPaste, FileText, LoaderCircle, Send, UploadCloud, X } from "lucide-react";
import React from "react";
import { useState } from "react";
import { useDropzone } from "react-dropzone";

const SAMPLE_EMAIL = `From: Security Team <security@example.com>
Reply-To: helpdesk-verify@other-example.net
Subject: Urgent account verification required

Your mailbox storage is full and your account will be suspended today.
Click here to verify your password: https://example.com/login`;

export default function EmailUploader({ onAnalyze, loading }) {
  const [files, setFiles] = useState([]);
  const [rawText, setRawText] = useState("");
  const [mode, setMode] = useState("paste");

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    accept: { "message/rfc822": [".eml"], "text/plain": [".eml", ".txt"] },
    maxFiles: 50,
    onDrop: (acceptedFiles) => {
      setFiles(acceptedFiles || []);
      if (acceptedFiles.length) setRawText("");
      if (acceptedFiles.length) setMode("upload");
    },
  });

  function submit(event) {
    event.preventDefault();
    if (!files.length && !rawText.trim()) return;
    onAnalyze({ file: files[0] || null, files, rawText });
  }

  return (
    <form className="input-panel" onSubmit={submit}>
      <div className="panel-heading">
        <div>
          <h2>Submit email</h2>
          <p>Use pasted email text or a saved email file.</p>
        </div>
      </div>

      <div className="mode-toggle" role="tablist" aria-label="Input mode">
        <button className={mode === "paste" ? "active" : ""} type="button" onClick={() => setMode("paste")}>
          <ClipboardPaste size={16} aria-hidden="true" />
          Paste
        </button>
        <button className={mode === "upload" ? "active" : ""} type="button" onClick={() => setMode("upload")}>
          <UploadCloud size={16} aria-hidden="true" />
          Upload
        </button>
      </div>

      {mode === "upload" ? (
        <>
          <div
            {...getRootProps({
              className: `dropzone ${isDragActive ? "dropzone-active" : ""}`,
            })}
          >
            <input {...getInputProps()} />
            <UploadCloud size={34} aria-hidden="true" />
            <strong>{isDragActive ? "Drop the email file" : "Upload email file"}</strong>
            <span>Use one or many saved .eml or .txt messages from your computer.</span>
          </div>

          {files.length ? (
            <div className="file-pill">
              <FileText size={18} aria-hidden="true" />
              <span>{files.length === 1 ? files[0].name : `${files.length} files selected`}</span>
              <button type="button" onClick={() => setFiles([])} aria-label="Remove files">
                <X size={16} aria-hidden="true" />
              </button>
            </div>
          ) : null}
        </>
      ) : (
        <div className="text-entry">
          <div className="label-row">
            <label className="textarea-label" htmlFor="raw-email">
              Raw email text
            </label>
            <button
              className="text-button"
              type="button"
              onClick={() => {
                setRawText(SAMPLE_EMAIL);
                setFiles([]);
              }}
            >
              Load sample
            </button>
          </div>
          <textarea
            id="raw-email"
            value={rawText}
            onChange={(event) => {
              setRawText(event.target.value);
              if (event.target.value) setFiles([]);
            }}
            placeholder="From: Security Team <security@example.com>&#10;Subject: Verify your account..."
          />
          <div className="input-meta">
            <span>{rawText.trim() ? `${rawText.trim().length} characters` : "Ready for analysis"}</span>
          </div>
        </div>
      )}

      <button className="primary-button" type="submit" disabled={loading || (!files.length && !rawText.trim())}>
        {loading ? <LoaderCircle className="spin" size={18} aria-hidden="true" /> : <Send size={18} aria-hidden="true" />}
        <span>{loading ? "Analyzing" : "Analyze email"}</span>
      </button>
    </form>
  );
}
