# Intentionally wasteful LLM usage for llm-cost-xray evals.
import anthropic
import openai

client = openai.OpenAI()
claude = anthropic.Anthropic()

SYSTEM_PROMPT = """You are a support agent. """ + "Follow policy. " * 60


def classify_ticket(text):
    # Premium model for a trivial classification, no output cap.
    resp = client.chat.completions.create(
        model="gpt-4",
        messages=[{"role": "user",
                   "content": f"Classify sentiment, yes or no: {text}"}],
    )
    return resp.choices[0].message.content


def answer(question, doc_path):
    doc = open(doc_path).read()
    prompt = f"Answer using this document:\n{doc}\nQ: {question}"
    resp = claude.messages.create(
        model="claude-opus-4",
        max_tokens=8000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
        stream=False,
    )
    return resp.content[0].text


def agent_loop(task):
    while True:
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": task}],
        )
        task = resp.choices[0].message.content
