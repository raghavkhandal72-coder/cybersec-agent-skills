# Intentionally wasteful sample for finops-killer evals.
import openai

client = openai.OpenAI()


def summarize_all(documents):
    results = []
    for doc in documents:
        # Premium model for a bulk summarization job, no iteration cap
        # on the outer agent loop, huge output budget.
        resp = client.chat.completions.create(
            model="gpt-4",
            max_tokens=100000,
            messages=[{"role": "user", "content": f"Summarize: {doc}"}],
        )
        results.append(resp.choices[0].message.content)
    return results
