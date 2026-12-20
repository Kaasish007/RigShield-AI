
from pathlib import Path

from langchain_community.document_loaders import (
    PyPDFLoader,
    TextLoader
)


# Project directories
BASE_DIR = Path(__file__).resolve().parent

DOCUMENT_DIR = BASE_DIR / "documents"


def load_pdf(file_path):

    loader = PyPDFLoader(str(file_path))

    return loader.load()


def load_text(file_path):

    loader = TextLoader(
        str(file_path),
        encoding="utf-8"
    )

    return loader.load()


def load_documents():

    documents = []

    supported_extensions = [".pdf", ".txt", ".md"]

    if not DOCUMENT_DIR.exists():
        raise FileNotFoundError(
            f"Document directory not found: {DOCUMENT_DIR}"
        )

    print("\nRIGSHIELD AI - DOCUMENT LOADER")
    print("=" * 50)

    for file_path in DOCUMENT_DIR.rglob("*"):

        if not file_path.is_file():
            continue

        if file_path.suffix.lower() not in supported_extensions:
            continue

        try:

            if file_path.suffix.lower() == ".pdf":
                loaded_docs = load_pdf(file_path)

            else:
                loaded_docs = load_text(file_path)

            documents.extend(loaded_docs)

            print("Loaded:", file_path.name)
            print("Pages/records:", len(loaded_docs))

        except Exception as error:

            print("Failed to load:", file_path.name)
            print("Reason:", error)

    print("\nDOCUMENT LOADING SUMMARY")
    print("-" * 40)
    print("Total documents/pages loaded:", len(documents))

    return documents


if __name__ == "__main__":

    loaded_documents = load_documents()

    if loaded_documents:

        print("\nSample extracted content:\n")

        print(loaded_documents[0].page_content[:500])

    else:

        print("\nNo supported documents found.")
