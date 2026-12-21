
import json
from pathlib import Path

import fitz
from langchain_text_splitters import RecursiveCharacterTextSplitter


# --------------------------------------------------
# 1. Define project paths
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

PDF_FILE = (
    PROJECT_ROOT
    / "knowledge_base"
    / "raw"
    / "nist"
    / "NIST_SP_800-82r3.pdf"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "knowledge_base"
    / "processed"
    / "nist_chunks.json"
)


# --------------------------------------------------
# 2. Extract text from the PDF
# --------------------------------------------------

print("Opening NIST PDF...")

document = fitz.open(PDF_FILE)

pages = []

for page_number, page in enumerate(document, start=1):

    page_text = page.get_text("text").strip()

    if page_text:
        pages.append({
            "page": page_number,
            "text": page_text
        })

document.close()

print("PDF pages processed:", len(pages))


# --------------------------------------------------
# 3. Configure text chunking
# --------------------------------------------------

text_splitter = RecursiveCharacterTextSplitter(
    chunk_size=1000,
    chunk_overlap=150,
    separators=["\n\n", "\n", ". ", " ", ""]
)


# --------------------------------------------------
# 4. Split pages into chunks
# --------------------------------------------------

chunks = []

for page in pages:

    page_chunks = text_splitter.split_text(
        page["text"]
    )

    for chunk_number, chunk_text in enumerate(
        page_chunks, start=1
    ):

        chunks.append({
            "chunk_id": f"NIST-P{page['page']}-C{chunk_number}",
            "source": "NIST SP 800-82 Rev. 3",
            "page": page["page"],
            "chunk_number": chunk_number,
            "text": chunk_text
        })


# --------------------------------------------------
# 5. Save processed chunks
# --------------------------------------------------

OUTPUT_FILE.parent.mkdir(
    parents=True,
    exist_ok=True
)

with open(OUTPUT_FILE, "w", encoding="utf-8") as file:

    json.dump(
        chunks,
        file,
        indent=4,
        ensure_ascii=False
    )


# --------------------------------------------------
# 6. Display processing summary
# --------------------------------------------------

print("\n========== NIST INGESTION SUMMARY ==========")

print("PDF pages with extracted text:", len(pages))
print("Total text chunks:", len(chunks))
print("Output file:", OUTPUT_FILE)

if chunks:
    print("\nSample extracted chunk:")
    print("----------------------------------------")
    print(chunks[0]["text"][:500])

print("\nNIST ingestion completed successfully!")
