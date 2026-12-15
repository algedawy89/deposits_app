pyinstaller --noconfirm --onefile --clean ^
  --name "DepositsServer" ^
  --add-data "templates;templates" ^
  --add-data "static;static" ^
  --collect-all uvicorn ^
  --collect-all fastapi ^
  --collect-all starlette ^
  --collect-all websockets ^
  main.py