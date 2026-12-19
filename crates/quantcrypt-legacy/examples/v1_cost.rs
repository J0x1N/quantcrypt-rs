//! Solo para benchmarks: cuánto cuesta en Rust cifrar datos con las primitivas de v1.
//!
//! Ejecuta sobre un archivo el mismo trabajo por byte que el cifrado de QuantCrypt 1.x
//! (máscara cSHAKE256 en un hilo auxiliar, AES-256-CTR y CMAC-AES-256), con claves fijas
//! y sin cabecera, derivación ni relleno. **El resultado no es un `.kptn`** ni se puede
//! descifrar: este proyecto no escribe el formato antiguo. Sirve para separar en
//! `benchmarks/bench_age.py` lo que se gana por cambiar de lenguaje de lo que se gana por
//! cambiar de formato.
//!
//! Uso: v1_cost <entrada> <salida>

use std::fs::File;
use std::io::{Read, Write};
use std::sync::mpsc;
use std::{env, error, thread};

use aes::Aes256;
use cmac::{Cmac, KeyInit, Mac};
use cshake::CShake256;
use cshake::digest::{ExtendableOutput, Update, XofReader};
use ctr::cipher::{KeyIvInit, StreamCipher};

const SEGMENT: usize = 1024 * 1024;

fn main() -> Result<(), Box<dyn error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("uso: v1_cost <entrada> <salida>".into());
    };
    let mut input = File::open(input)?;
    let mut output = File::create_new(output)?;
    let total = input.metadata()?.len();

    let mut xof = CShake256::new_with_function_name(b"", b"benchmark");
    xof.update(&[1; 32]);
    let mut keystream = xof.finalize_xof();
    let mut ctr = ctr::Ctr128BE::<Aes256>::new((&[2u8; 32]).into(), (&[3u8; 16]).into());
    let mut mac = <Cmac<Aes256> as KeyInit>::new((&[2u8; 32]).into());

    let (ready_tx, ready_rx) = mpsc::sync_channel::<Vec<u8>>(2);
    let (spare_tx, spare_rx) = mpsc::channel::<Vec<u8>>();
    thread::scope(|scope| -> Result<(), Box<dyn error::Error>> {
        scope.spawn(move || {
            let mut remaining = total;
            while remaining > 0 {
                let mut mask = spare_rx.try_recv().unwrap_or_else(|_| vec![0; SEGMENT]);
                keystream.read(&mut mask);
                if ready_tx.send(mask).is_err() {
                    return;
                }
                remaining = remaining.saturating_sub(SEGMENT as u64);
            }
        });

        let ready = ready_rx;
        let mut buf = vec![0u8; SEGMENT];
        let mut remaining = total;
        while remaining > 0 {
            let n = remaining.min(SEGMENT as u64) as usize;
            let data = &mut buf[..n];
            input.read_exact(data)?;
            let mask = ready.recv()?;
            for (byte, m) in data.iter_mut().zip(mask.iter()) {
                *byte ^= m;
            }
            let _ = spare_tx.send(mask);
            ctr.apply_keystream(data);
            Mac::update(&mut mac, data);
            output.write_all(data)?;
            remaining -= n as u64;
        }
        Ok(())
    })?;
    output.write_all(&mac.finalize().into_bytes())?;
    output.sync_all()?;
    Ok(())
}
