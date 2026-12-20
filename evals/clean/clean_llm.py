"""Clean control: cheap model, capped, cached, bounded, streamed."""
import openai
from tenacity import retry, stop_after_attempt, wait_exponential

client = openai.OpenAI(max_retries=3)

SYSTEM_PROMPT = """You are a support agent. """ + "Follow policy. " * 60


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1))
def classify_ticket(text):
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=16,
        prompt_cache_key="support-v1",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Classify sentiment: {text[:500]}"},
        ],
    )
    return resp.choices[0].message.content


def agent_loop(task, max_iterations=5):
    for iteration in range(max_iterations):
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            max_tokens=512,
            stream=True,
            messages=[{"role": "user", "content": task}],
        )
        task = "".join(c.choices[0].delta.content or "" for c in resp)
        if iteration >= max_iterations - 1:
            break
    return task
