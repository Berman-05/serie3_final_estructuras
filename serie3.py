import random
import math
from collections import Counter



def fnv1(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h = h * 0x100000001b3
        h = h ^ b
        h &= 0xFFFFFFFFFFFFFFFF
    return h



class Nodo:
    def __init__(self, simb=None, freq=0, izq=None, der=None):
        self.simb = simb
        self.freq = freq
        self.izq = izq
        self.der = der
    def __lt__(self, ot): return self.freq < ot.freq

def construir_arbol(data: bytes):
    freq = Counter(data)
    nodos = [Nodo(s, f) for s, f in freq.items()]
    while len(nodos) > 1:
        nodos.sort()
        a = nodos.pop(0)
        b = nodos.pop(0)
        nodos.append(Nodo(None, a.freq + b.freq, a, b))
    return nodos[0]

def mapa_codigos(nodo, pref="", cod={}):
    if nodo.simb is not None:
        cod[nodo.simb] = pref or "0"
    else:
        mapa_codigos(nodo.izq, pref + "0", cod)
        mapa_codigos(nodo.der, pref + "1", cod)
    return cod



def comprimir(data: bytes):
    arbol = construir_arbol(data)
    cods = mapa_codigos(arbol)
    bitstr = ''.join(cods[b] for b in data)
    return bitstr, arbol


def descomprimir(bitstr, arbol):
    out = []
    nodo = arbol
    for b in bitstr:
        nodo = nodo.izq if b == '0' else nodo.der
        if nodo.simb is not None:
            out.append(nodo.simb)
            nodo = arbol
    return bytes(out)



import random

def es_primo(n):
    if n < 2: return False
    for i in range(2, int(n**0.5)+1):
        if n % i == 0:
            return False
    return True

def generar_primo(peq=1000, gran=5000):
    while True:
        n = random.randint(peq, gran)
        if es_primo(n):
            return n

def inv_mod(a, m):

    for i in range(1, m):
        if (a * i) % m == 1:
            return i
    return None   

def generar_claves():
    while True:
        p = generar_primo()
        q = generar_primo()
        if p != q:
            break

    n = p * q
    phi = (p - 1) * (q - 1)

    for e in [3, 5, 7, 11, 17, 257]:
        d = inv_mod(e, phi)
        if d is not None:
            return (n, e), (n, d)

    e = 3
    d = inv_mod(e, phi)
    return (n, e), (n, d)


def firmar(valor, priv):
    n, d = priv
    return pow(valor, d, n)

def verificar(firma, pub):
    n, e = pub
    return pow(firma, e, n)


mensaje = b""
hash_msj = None
comp = None
arbol = None
firma = None
pub = None
priv = None
trans = {}

while True:
    print("1. Ingresar mensaje")
    print("2. Calcular hash FNV-1")
    print("3. Comprimir mensaje")
    print("4. Firmar (RSA simple)")
    print("5. Simular envio")
    print("6. Descomprimir y verificar firma")
    print("7. Mostrar autenticidad")
    print("0. Salir")
    op = input("> ")

    if op == "1":
        mensaje = input("Mensaje: ").encode()
        print("Guardado.")

    elif op == "2":
        hash_msj = fnv1(mensaje)
        print("Hash:", hex(hash_msj))

    elif op == "3":
        comp, arbol = comprimir(mensaje)
        print("Comprimido. Bits:", len(comp))

    elif op == "4":
        pub, priv = generar_claves()
        firma = firmar(hash_msj, priv)
        print("Clave pública:", pub)
        print("Firma:", firma)

    elif op == "5":
        trans = {"bits": comp, "arbol": arbol, "firma": firma, "pub": pub}
        print("Mensaje enviado.")

    elif op == "6":
        rec = descomprimir(trans["bits"], trans["arbol"])
        nuevo_hash = fnv1(rec)
        verif = verificar(trans["firma"], trans["pub"])
        print("Hash recibido:", hex(nuevo_hash))
        print("Firma verificada da:", hex(verif))
        trans["ok"] = (nuevo_hash == verif)

    elif op == "7":
        if trans.get("ok"): print("AUTÉNTICO")
        else: print("ALTERADO o inválido")

    elif op == "0":
        break
