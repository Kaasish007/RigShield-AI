
from functools import lru_cache
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

CHROMA_PATH = (
    PROJECT_ROOT
    / "knowledge_base"
    / "chroma_db"
)

EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"

MITRE_COLLECTION_NAME = "mitre_ics_techniques"
NIST_COLLECTION_NAME = "nist_ot_security"


# ---------------------------------------------------------
# Resource initialization
# ---------------------------------------------------------

@lru_cache(maxsize=1)
def get_embedding_model():
    """Load the same embedding model used to build both stores."""

    return SentenceTransformer(
        EMBEDDING_MODEL_NAME,
        device="cpu"
    )


@lru_cache(maxsize=1)
def get_chroma_client():
    """Connect to the existing persistent Chroma database."""

    return chromadb.PersistentClient(
        path=str(CHROMA_PATH)
    )


@lru_cache(maxsize=1)
def get_collections():
    """Connect to the existing MITRE and NIST collections."""

    client = get_chroma_client()

    mitre = client.get_collection(
        name=MITRE_COLLECTION_NAME
    )

    nist = client.get_collection(
        name=NIST_COLLECTION_NAME
    )

    return mitre, nist


# ---------------------------------------------------------
# Empty result helper
# ---------------------------------------------------------

def empty_collection_result():
    return {
        "ids": [[]],
        "documents": [[]],
        "metadatas": [[]],
        "distances": [[]]
    }


# ---------------------------------------------------------
# Main retrieval function
# ---------------------------------------------------------

def retrieve_knowledge(incident, top_k=5):
    """
    Retrieve MITRE and NIST knowledge independently.

    Uses the same embedding model and persistent Chroma
    collections used during vector-store construction.
    """

    if not isinstance(incident, str) or not incident.strip():
        raise ValueError("Incident must be a non-empty string.")

    if (
        not isinstance(top_k, int)
        or isinstance(top_k, bool)
        or top_k < 1
    ):
        raise ValueError("top_k must be a positive integer.")

    results = {
        "incident": incident,
        "mitre": None,
        "nist": None,
        "retrieval_errors": {
            "embedding": None,
            "mitre": None,
            "nist": None
        }
    }

    # -----------------------------------------------------
    # 1. Generate query embedding
    # -----------------------------------------------------

    try:
        embedding_model = get_embedding_model()

        query_embedding = embedding_model.encode(
            incident,
            show_progress_bar=False
        ).tolist()

    except Exception as error:
        results["retrieval_errors"]["embedding"] = (
            f"{type(error).__name__}: {error}"
        )
        return results

    # -----------------------------------------------------
    # 2. Connect to existing collections
    # -----------------------------------------------------

    try:
        mitre_collection, nist_collection = get_collections()

    except Exception as error:
        error_message = (
            f"{type(error).__name__}: {error}"
        )

        results["retrieval_errors"]["mitre"] = error_message
        results["retrieval_errors"]["nist"] = error_message

        return results

    # -----------------------------------------------------
    # 3. Retrieve MITRE techniques
    # -----------------------------------------------------

    try:
        count = mitre_collection.count()

        if count > 0:
            results["mitre"] = mitre_collection.query(
                query_embeddings=[query_embedding],
                n_results=min(top_k, count),
                include=[
                    "documents",
                    "metadatas",
                    "distances"
                ]
            )
        else:
            results["mitre"] = empty_collection_result()

    except Exception as error:
        results["retrieval_errors"]["mitre"] = (
            f"{type(error).__name__}: {error}"
        )

    # -----------------------------------------------------
    # 4. Retrieve NIST passages
    # -----------------------------------------------------

    try:
        count = nist_collection.count()

        if count > 0:
            results["nist"] = nist_collection.query(
                query_embeddings=[query_embedding],
                n_results=min(top_k, count),
                include=[
                    "documents",
                    "metadatas",
                    "distances"
                ]
            )
        else:
            results["nist"] = empty_collection_result()

    except Exception as error:
        results["retrieval_errors"]["nist"] = (
            f"{type(error).__name__}: {error}"
        )

    return results
