import React, { useState } from 'react';
import { Bot, ExternalLink, Lock, Send, Sparkles, User } from 'lucide-react';
import { api } from '../../api/client';

const SAMPLE_QUESTIONS = [
  'Which sensors are currently registered?',
  'Show me all high-risk sensors.',
  'Which sensor has the highest rejection rate?',
  'Which zone has the most suspicious activity?',
  'What are the most common rejection reasons?',
  'Summarise recent security activity.',
];

export function AdminChatbotView({ onOpenSensor, onInspectEventById }) {
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      text:
        'Ask HYDATA Intelligence about registered sensors, risk classifications, rejection rates, suspicious events, or zone hotspots. ' +
        'All responses are queried directly from stored gateway logs in read-only mode.',
      intent: 'welcome',
      references: [],
    },
  ]);
  const [context, setContext] = useState({});
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);

  const askQuestion = async (qText) => {
    const clean = qText.trim();
    if (!clean || sending) return;

    setMessages((prev) => [...prev, { role: 'user', text: clean }]);
    setInput('');
    setSending(true);

    try {
      const res = await api.queryAdminChatbot(clean, context);
      setContext(res.updated_context || {});
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          intent: res.intent,
          supported: res.supported,
          references: res.references || [],
        },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: err.message || 'Failed to query HYDATA Intelligence.',
          intent: 'error',
          supported: false,
          references: [],
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    askQuestion(input);
  };

  return (
    <div className="view-animate admin-chat-layout">
      <div className="card-panel admin-chat-main">
        <div className="card-header" style={{ marginBottom: '12px', flexWrap: 'wrap' }}>
          <h3 className="card-title">
            <Bot size={18} color="#a78bfa" />
            HYDATA Intelligence
          </h3>
          <span className="badge badge-pass mono">
            <Lock size={11} />
            READ-ONLY ANALYTICS ENGINE
          </span>
        </div>

        <div className="admin-chat-messages" role="log" aria-live="polite" aria-label="HYDATA Intelligence Conversation">
          {messages.map((msg, idx) => (
            <div key={idx} className={`admin-chat-bubble ${msg.role}`}>
              <div className="admin-chat-avatar" aria-hidden="true">
                {msg.role === 'user' ? <User size={14} /> : <Bot size={14} />}
              </div>
              <div className="admin-chat-body">
                <div className="admin-chat-text">{msg.text}</div>

                {msg.references && msg.references.length > 0 && (
                  <div className="admin-chat-refs">
                    {msg.references.map((ref, rIdx) => {
                      if (ref.type === 'sensor') {
                        return (
                          <button
                            key={rIdx}
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onOpenSensor(ref.id)}
                          >
                            <ExternalLink size={11} /> Sensor: {ref.id}
                          </button>
                        );
                      }
                      if (ref.type === 'event' && ref.id) {
                        return (
                          <button
                            key={rIdx}
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onInspectEventById(ref.id)}
                          >
                            <ExternalLink size={11} /> Event #{ref.id}
                          </button>
                        );
                      }
                      return (
                        <span key={rIdx} className="badge badge-neutral mono">
                          {ref.type}: {ref.id}
                        </span>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="admin-chat-form">
          <input
            type="text"
            className="input"
            aria-label="Ask HYDATA Intelligence"
            placeholder="Ask about sensors, rejection rates, events, zones, or follow-ups like 'Show me why'..."
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending}
          />
          <button type="submit" className="btn btn-primary" disabled={sending || !input.trim()}>
            <Send size={14} />
            {sending ? 'Querying...' : 'Ask'}
          </button>
        </form>
      </div>

      {/* Right Rail: Quick Example Queries & Capabilities */}
      <aside className="card-panel admin-chat-rail" aria-label="Sample Questions and Guardrails">
        <div className="card-header" style={{ marginBottom: '10px' }}>
          <h4 className="card-title" style={{ fontSize: '0.88rem' }}>
            <Sparkles size={15} color="#38bdf8" />
            Suggested Queries
          </h4>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '7px' }}>
          {SAMPLE_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              className="admin-chat-prompt-btn"
              onClick={() => askQuestion(q)}
              disabled={sending}
            >
              {q}
            </button>
          ))}
        </div>

        <div className="notice-box" style={{ marginTop: '14px' }}>
          Follow-up context is tracked per session (e.g. ask <strong>"Which sensor has the highest rejection rate?"</strong> then follow with <strong>"Show me why"</strong>). Write actions and credential queries are strictly blocked.
        </div>
      </aside>
    </div>
  );
}
