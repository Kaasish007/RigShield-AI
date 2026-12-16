
print("RigShield AI - Testing Ollama connection")

import ollama

print("Connecting to Qwen...")

response = ollama.chat(
    model="qwen2.5:1.5b",
    messages=[
        {
            "role": "user",
            "content": "Explain Modbus TCP in three simple sentences."
        }
    ]
)

print("\nQwen Response:")
print(response["message"]["content"])

print("\nConnection test completed!")
