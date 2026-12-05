"use client";

import { useRef, useState } from "react";
import { MessageSquare, Send, Sparkles, Trash2, X } from "lucide-react";

const ADAPTION_CHAT_MODELS = [
  "gemma-4-26b-a4b-it",
  "qwen3.8-27b",
  "deepseek-v4-flash",
  "glm-5.3-flash",
] as const;

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  model?: string;
}

export function ServerChatWidget({
  open,
  onToggle,
  workspaceName,
}: {
  open: boolean;
  onToggle: (next: boolean) => void;
  workspaceName: string;
}) {
  const [model, setModel] = useState<string>("gemma-4-26b-a4b-it");
  const [question, setQuestion] = useState("");
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const seqRef = useRef(0);

  async function askQuestion(rawText: string) {
    const clean = rawText.trim();
    if (!clean || sending) return;

    seqRef.current += 1;
    const userMsg: ChatMessage = {
      id: `u-${seqRef.current}`,
      role: "user",
      text: clean,
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setQuestion("");
    setSending(true);

    try {
      const res = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: clean,
          model,
          history: messages.slice(-6).map((m) => ({
            role: m.role,
            text: m.text,
          })),
        }),
      });
      const json = (await res.json()) as {
        ok?: boolean;
        answer?: string;
        model?: string;
        error?: string;
      };
      seqRef.current += 1;
      const assistantMsg: ChatMessage = {
        id: `a-${seqRef.current}`,
        role: "assistant",
        text:
          json.answer ||
          json.error ||
          "Sorry, I could not reach the AI assistant right now.",
        model: json.model,
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch {
      seqRef.current += 1;
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${seqRef.current}`,
          role: "assistant",
          text: "Network error reaching the server assistant.",
        },
      ]);
    } finally {
      setSending(false);
    }
  }

  return (
    <>
      {!open && (
        <button
          type="button"
          className="server-chat-fab"
          onClick={() => onToggle(true)}
          aria-label="Open Server AI Chat"
        >
          <MessageSquare size={17} />
          <span>Ask Server AI</span>
        </button>
      )}

      {open && (
        <aside className="server-chat-drawer" aria-label="Server AI Assistant">
          <div className="server-chat-head">
            <div className="server-chat-head-top">
              <div className="inline" style={{ flexWrap: "nowrap", minWidth: 0 }}>
                <Sparkles size={15} className="purple" style={{ flexShrink: 0 }} />
                <strong>Server AI Chat</strong>
              </div>
              <div className="server-chat-actions">
                {messages.length > 0 && (
                  <button
                    type="button"
                    className="icon-btn"
                    title="Clear chat"
                    aria-label="Clear chat"
                    onClick={() => setMessages([])}
                  >
                    <Trash2 size={14} />
                  </button>
                )}
                <button
                  type="button"
                  className="icon-btn"
                  title="Minimize chat"
                  aria-label="Minimize chat"
                  onClick={() => onToggle(false)}
                >
                  <X size={16} />
                </button>
              </div>
            </div>
            <div className="server-chat-head-sub">
              <small className="muted" style={{ fontSize: 11 }}>
                {workspaceName} · Adaption AI
              </small>
              <select
                aria-label="Server Chat AI Model"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                style={{ fontSize: 11, padding: "3px 6px", maxWidth: 165 }}
              >
                {ADAPTION_CHAT_MODELS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="server-chat-body">
            {messages.length === 0 && (
              <div className="stack" style={{ gap: 10 }}>
                <p className="muted" style={{ fontSize: 12.5, margin: 0 }}>
                  Ask any question about your website, server load, crashes,
                  connected paths, or past fixes — in plain English.
                </p>
                <div className="stack" style={{ gap: 6 }}>
                  {[
                    "How is my website doing right now?",
                    "Why did CPU or speed spike recently?",
                    "What happens if Backend-FixMyCmapus slows down?",
                    "How did Sentinel fix the latest issue?",
                  ].map((q) => (
                    <button
                      type="button"
                      key={q}
                      className="secondary"
                      style={{ textAlign: "left", justifyContent: "flex-start" }}
                      onClick={() => void askQuestion(q)}
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map((m) => (
              <div
                key={m.id}
                className={`server-chat-bubble ${m.role === "user" ? "is-user" : "is-ai"}`}
              >
                <div className="server-chat-text">{m.text}</div>
                {m.model && (
                  <small className="mono muted" style={{ fontSize: 10 }}>
                    {m.model}
                  </small>
                )}
              </div>
            ))}
          </div>

          <form
            className="server-chat-foot"
            onSubmit={(e) => {
              e.preventDefault();
              void askQuestion(question);
            }}
          >
            <input
              aria-label="Ask any question about your server"
              placeholder="Ask anything about your server..."
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              maxLength={700}
            />
            <button
              type="submit"
              className="primary"
              disabled={sending || !question.trim()}
            >
              <Send size={14} />
              {sending ? "…" : "Ask"}
            </button>
          </form>
        </aside>
      )}
    </>
  );
}
