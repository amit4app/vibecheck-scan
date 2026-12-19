import OpenAI from "openai";
import { auth } from "@/lib/auth";
import { limiter } from "@/lib/limiter";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response("Sign in first", { status: 401 });
  if (!(await limiter.allow(session.user.id))) return new Response("Slow down", { status: 429 });
  const { question } = await req.json();
  const answer = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 400,
    messages: [{ role: "user", content: String(question).slice(0, 2000) }],
  });
  return Response.json(answer);
}
