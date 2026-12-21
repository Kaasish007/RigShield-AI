
import json
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


# --------------------------------------------------
# 1. Define project paths
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    PROJECT_ROOT
    / "knowledge_base"
    / "processed"
    / "nist_chunks.json"
)

CHROMA_PATH = (
    PROJECT_ROOT
    / "knowledge_base"
    / "chroma_db"
)


# --------------------------------------------------
# 2. Load the embedding model
# --------------------------------------------------

print("Loading embedding model...")

embedding_model = SentenceTransformer(
    "all-MiniLM-L6-v2",
    device="cpu"
)


# --------------------------------------------------
# 3. Connect to ChromaDB
# --------------------------------------------------

print("Connecting to ChromaDB...")

client = chromadb.PersistentClient(
    path=str(CHROMA_PATH)
)

collection = client.get_or_create_collection(
    name="nist_ot_security",
    metadata={
        "description": "NIST SP 800-82 Rev. 3 OT Security Guidance"
    }
)


# --------------------------------------------------
# 4. Read processed NIST chunks
# --------------------------------------------------

with open(INPUT_FILE, "r", encoding="utf-8") as file:
    chunks = json.load(file)

print("Total NIST chunks loaded:", len(chunks))


# --------------------------------------------------
# 5. Prepare documents and metadata
# --------------------------------------------------

documents = []
metadatas = []
ids = []

for chunk in chunks:

    documents.append(chunk["text"])

    metadatas.append({
        "source": chunk["source"],
        "page": chunk["page"],
        "chunk_number": chunk["chunk_number"],
        "chunk_id": chunk["chunk_id"]
    })

    ids.append(chunk["chunk_id"])


# --------------------------------------------------
# 6. Generate embeddings and store in batches
# --------------------------------------------------

BATCH_SIZE = 100

print("\nGenerating embeddings and storing in ChromaDB...")

for start in range(0, len(documents), BATCH_SIZE):

    end = start + BATCH_SIZE

    batch_documents = documents[start:end]
    batch_metadatas = metadatas[start:end]
    batch_ids = ids[start:end]

    batch_embeddings = embedding_model.encode(
        batch_documents,
        show_progress_bar=False
    ).tolist()

    collection.upsert(
        ids=batch_ids,
        documents=batch_documents,
        metadatas=batch_metadatas,
        embeddings=batch_embeddings
    )

    print(f"Stored {min(end, len(documents))}/{len(documents)} chunks")


# --------------------------------------------------
# 7. Display final summary
# --------------------------------------------------

print("\n========== NIST VECTOR STORE SUMMARY ==========")

print("Collection:", collection.name)
print("Total stored chunks:", collection.count())
print("Database location:", CHROMA_PATH)

print("\nNIST vector store built successfully!")
