#!/usr/bin/env python3
"""Resume la base de datos del honeypot en ataques.json para la web.

Uso:  python3 exportar_ataques.py ruta/a/attacks.db [ataques.json]

Solo guarda recuentos (total, fechas, rutas y horas). Nunca escribe IP,
cabeceras ni cuerpos de las peticiones.
"""
import ipaddress
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path


def ruta_limpia(ruta):
    # Fuera la query (puede llevar datos) y los caracteres raros
    ruta = (ruta or "/").split("?")[0].split("#")[0]
    ruta = "".join(c for c in ruta if c.isprintable())
    return ruta[:48] or "/"


def es_externa(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    db = Path(sys.argv[1])
    salida = Path(sys.argv[2] if len(sys.argv) > 2 else "ataques.json")
    if not db.is_file():
        sys.exit(f"No encuentro {db}")

    con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    # Tus propias pruebas en local no cuentan como ataques
    filas = [(ts, ruta) for ts, ruta, ip in con.execute(
        "SELECT timestamp, path, ip FROM attacks ORDER BY timestamp") if es_externa(ip)]
    con.close()
    if not filas:
        sys.exit("No hay peticiones externas en la base de datos.")

    rutas, horas = Counter(), [0] * 24
    for ts, ruta in filas:
        rutas[ruta_limpia(ruta)] += 1
        horas[int(ts[11:13])] += 1

    datos = {
        "total": len(filas),
        "desde": filas[0][0][:10],
        "hasta": filas[-1][0][:10],
        "rutas": rutas.most_common(6),
        "horas": horas,
    }
    salida.write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")
    print(f"{len(filas)} peticiones resumidas en {salida}. Revisa las rutas antes de subirlo:")
    for ruta, n in datos["rutas"]:
        print(f"  {n:6}  {ruta}")


if __name__ == "__main__":
    main()
