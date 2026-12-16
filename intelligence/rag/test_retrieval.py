
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


# --------------------------------------------------
# 1. Define project paths
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CHROMA_PATH = PROJECT_ROOT / "knowledge_base" / "chroma_db"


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

collection = client.get_collection(
    name="mitre_ics_techniques"
)

print("Total techniques available:", collection.count())


# --------------------------------------------------
# 4. Enter an incident description
# --------------------------------------------------

incident = input(
    "\nEnter an industrial security incident: "
)


# --------------------------------------------------
# 5. Convert incident into an embedding
# --------------------------------------------------

query_embedding = embedding_model.encode(
    incident
).tolist()


# --------------------------------------------------
# 6. Search for relevant MITRE techniques
# --------------------------------------------------

results = collection.query(
    query_embeddings=[query_embedding],
    n_results=5
)


# --------------------------------------------------
# 7. Display retrieved techniques
# --------------------------------------------------

print("\n========== RETRIEVED MITRE TECHNIQUES ==========")

for i in range(len(results["ids"][0])):

    metadata = results["metadatas"][0][i]
    document = results["documents"][0][i]
    distance = results["distances"][0][i]

    print(f"\nResult {i + 1}")
    print("----------------------------------------")

    print("Technique ID:", metadata["mitre_id"])
    print("Technique Name:", metadata["name"])
    print("Distance:", round(distance, 4))
    print("MITRE URL:", metadata["url"])

    print("\nDescription:")
    print(document)

print("\nRetrieval test completed!")
