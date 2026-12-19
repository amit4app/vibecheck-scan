import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export function Chat({ reply }: { reply: string }) {
  return <div className="bubble" dangerouslySetInnerHTML={{ __html: reply }} />;
}

export async function ask(question: string) {
  const r = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: question }],
  });
  return r.choices[0].message.content;
}
