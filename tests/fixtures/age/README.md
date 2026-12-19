# Archivos generados con age de Go

Archivos cifrados con [age](https://github.com/FiloSottile/age) v1.4.0, la implementación de
referencia, para una clave poscuántica (`age-keygen -pq`). Comprueban en cada ejecución de
los tests que seguimos leyendo lo que escribe otra implementación.

- `identity.txt`: la clave secreta. **Es pública a propósito y solo sirve para estos tests.**
- `<n>.age`: `n` bytes, donde el byte `i` vale `i % 251`, cifrados para esa clave.

La prueba en vivo, en los dos sentidos, está en [`../../interop.py`](../../interop.py).
