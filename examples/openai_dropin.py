"""Drop-in guarded completion using the standard OpenAI-compatible client.

Install: pip install openai
Usage:   AEGIS_KEY=... AEGIS_URL=http://localhost:8000 python examples/openai_dropin.py
"""

import os

from openai import OpenAI

client = OpenAI(
    base_url=f"{os.environ.get('AEGIS_URL', 'http://localhost:8000')}/v1",
    api_key=os.environ["AEGIS_KEY"],
)

response = client.chat.completions.create(
    model=os.environ.get("AEGIS_MODEL", "ollama/llama3.2"),
    messages=[{"role": "user", "content": "Summarize our refund policy."}],
)
print(response.choices[0].message.content)
