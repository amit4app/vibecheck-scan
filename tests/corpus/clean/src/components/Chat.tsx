import DOMPurify from "dompurify";

export function Chat({ reply, html }: { reply: string; html: string }) {
  return (
    <div>
      <p className="bubble">{reply}</p>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
    </div>
  );
}

export async function ask(question: string) {
  const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ question }) });
  return res.json();
}
