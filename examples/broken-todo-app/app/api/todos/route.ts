import OpenAI from "openai";
import { db } from "@/lib/db";

const openai = new OpenAI();

export async function GET(req: Request) {
  const user = new URL(req.url).searchParams.get("user");
  const rows = await db.query(`SELECT * FROM todos WHERE owner = '${user}'`);
  return Response.json(rows);
}

export async function POST(req: Request) {
  const { text } = await req.json();
  const summary = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: `Write a to-do for: ${text}` }],
  });
  return Response.json(summary);
}
