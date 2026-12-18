"""Gera o arquivo de versão do Windows (Propriedades → Detalhes do .exe) para o PyInstaller."""
import re
import sys
from pathlib import Path

raiz = Path(__file__).resolve().parent.parent
versao = re.search(r'__version__ = "([^"]+)"', (raiz / "webcheck" / "__init__.py").read_text()).group(1)
numeros = tuple(int(x) for x in (versao.split(".") + ["0", "0", "0"])[:4])

conteudo = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={numeros}, prodvers={numeros}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('041604B0', [
      StringStruct('CompanyName', 'GSSantana129'),
      StringStruct('FileDescription', 'webcheck - check-up de seguranca para o seu site'),
      StringStruct('FileVersion', '{versao}'),
      StringStruct('InternalName', 'webcheck'),
      StringStruct('LegalCopyright', 'MIT License - github.com/GSSantana129/webcheck'),
      StringStruct('OriginalFilename', 'webcheck.exe'),
      StringStruct('ProductName', 'webcheck'),
      StringStruct('ProductVersion', '{versao}')])]),
    VarFileInfo([VarStruct('Translation', [0x0416, 1200])])
  ]
)
"""
destino = Path(sys.argv[1] if len(sys.argv) > 1 else "versao_windows.txt")
destino.write_text(conteudo, encoding="utf-8")
print(versao)
