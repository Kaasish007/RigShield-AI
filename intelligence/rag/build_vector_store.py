
import json
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = PROJECT_ROOT / "knowledge_base" / "processed" / "mitre_techniques.json"
CHROMA_PATH = PROJECT_ROOT / "knowledge_base" / "chroma_db"

# Load the local embedding model
print("Loading embedding model...")
embedding_model = SentenceTransformer("all-MiniLM-L6-v2", device="cpu")

# Connect to persistent ChromaDB
client = chromadb.PersistentClient(path=str(CHROMA_PATH))

collection = client.get_or_create_collection(
    name="mitre_ics_techniques",
    metadata={"description": "MITRE ATT&CK for ICS techniques"}
)

# Read processed MITRE techniques
with open(INPUT_FILE, "r", encoding="utf-8") as file:
    techniques = json.load(file)

# Prepare active techniques for storage
documents = []
metadatas = []
ids = []

for technique in techniques:
    if technique.get("revoked") or technique.get("deprecated"):
        continue

    text_content = f"""
    MITRE Technique: {technique['name']}
    Technique ID: {technique['mitre_id']}
    Description: {technique['description']}
    Tactics: {', '.join(technique.get('tactics', []))}
    Platforms: {', '.join(technique.get('platforms', []))}
    """

    documents.append(text_content.strip())

    metadatas.append({
        "mitre_id": technique["mitre_id"],
        "name": technique["name"],
        "url": technique.get("mitre_url", ""),
        "source": "MITRE ATT&CK for ICS"
    })

    ids.append(technique["mitre_id"])

# Generate embeddings
print(f"Generating embeddings for {len(documents)} techniques...")
embeddings = embedding_model.encode(documents).tolist()

# Store documents and embeddings in ChromaDB
if documents:
    collection.upsert(
        ids=ids,
        documents=documents,
        metadatas=metadatas,
        embeddings=embeddings
    )

print("\nVector store built successfully!")
print("Stored techniques:", collection.count())
print("Database location:", CHROMA_PATH)
