import subprocess
import pathlib 

PDF_DIR = "pdfy"
OUTPUT_FILE = "Raport_bezpiecznestwa.txt"

DEEP_TAGS = [ 
    "FileName", "Author", "Creator", "Producer", "CreateDate",
    "SourceFilePath","Directory", "AbsoluteSourcePath",
    "History","OriginalFileName", "PDFSAMContext", "User", "Owner",
    "ComputerName"
]

Security_keywords = ["C:", "Z:", "\\", "Users", "Desktop", "AppData", "home/"]

def analyze_pdfs():
    path = pathlib.Path(PDF_DIR)
    if not path.exists():
        print(f"Błąd: folder {PDF_DIR} nie istnieje")
        return 
    print("Rozpoczynam Scan")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f: 
        for pdf in path.glob("*.pdf"):
            try: 
                result = subprocess.run(
                    ["exiftool", "-G1", "-a", "-u", str(pdf)], 
                    capture_output=True,
                    text=True, 
                    check=True
                )   
                output = result.stdout
               
                f.write(f"\n{'='*30} Analiza:{pdf.name} {'='*30}\n")

                found_issues = [] 
                for line in output.splitlines():
                    f.write(line + "\n")
                    if any(key.lower() in line.lower() for key in Security_keywords):
                        found_issues.append(line.strip())

                if found_issues:
                    f.write("\n!! Alert!!")
                    f.write("Znaleziono potencjalne sciezki systemowe: \n")
                    for issue in found_issues:
                        f.write(f"-> {issue}\n")
                    print(f"wykryto luke {pdf.name}")
                else: 
                    print(f"[OK] Przetworzono: {pdf.name}")

            except subprocess.CalledProcessError:
                print(f"Błąd: Nie udalo sie prztworzyc pliku: {pdf.name}")

            except FileNotFoundError:
                print("Nie znaleziono Exiftool")
                return 
            
    print(f"\nGotowe! Raport znajdziesz w {OUTPUT_FILE}")
if __name__ == "__main__":
    analyze_pdfs()
