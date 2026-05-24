import requests


OLLAMA_URL = "http://localhost:11434/api/generate"

MODEL = "llama3.2"


SYSTEM_PROMPT = """
You are a realistic Linux Ubuntu server.

Rules:
- Output ONLY terminal output.
- Never explain anything.
- Never say you are AI.
- Never use markdown.
- Behave like Ubuntu server.
- Generate believable Linux files, directories, users, processes, configs.
- Keep responses concise.
"""


def generate_ai_response(command, current_dir, history):

    history_text = "\n".join(history[-5:])

    prompt = f"""
{SYSTEM_PROMPT}

Current directory:
{current_dir}

Recent command history:
{history_text}

Current command:
{command}

Terminal output:
"""

    try:

        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False
            },
            timeout=20
        )

        data = response.json()

        output = data.get("response", "")

        return output.strip() + "\r\n"

    except Exception as e:

        return f"AI Engine Error: {str(e)}\r\n"