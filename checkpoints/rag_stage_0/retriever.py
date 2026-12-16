
def retrieve_knowledge(incident, top_k=5):
    """
    Retrieve MITRE and NIST knowledge independently.

    A failure in one collection does not prevent querying the other.
    Embedding failures affect both collections.
    """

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

    if not isinstance(top_k, int) or isinstance(top_k, bool) or top_k < 1:
        raise ValueError("top_k must be a positive integer.")

    # Generate the incident embedding.
    try:
        query_embedding = embedding_model.encode(
            incident
        ).tolist()

    except Exception as error:
        results["retrieval_errors"]["embedding"] = (
            f"{type(error).__name__}: {error}"
        )
        return results

    # Query MITRE independently.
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
            results["mitre"] = {
                "ids": [[]],
                "documents": [[]],
                "metadatas": [[]],
                "distances": [[]]
            }

    except Exception as error:
        results["retrieval_errors"]["mitre"] = (
            f"{type(error).__name__}: {error}"
        )

    # Query NIST independently.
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
            results["nist"] = {
                "ids": [[]],
                "documents": [[]],
                "metadatas": [[]],
                "distances": [[]]
            }

    except Exception as error:
        results["retrieval_errors"]["nist"] = (
            f"{type(error).__name__}: {error}"
        )

    return results
