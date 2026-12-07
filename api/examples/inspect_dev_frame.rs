use alloy::hex;
use ruint::aliases::U256;
use std::io::Read;
use zksync_os_api::dev_frame::{check_payment_authorization, inspect, SimulatedAccount};
fn bytes<const N: usize>(s: &str) -> Result<[u8; N], String> {
    hex::decode_to_array(s).map_err(|e| e.to_string())
}
fn number(s: &str) -> Result<u64, String> {
    s.parse().map_err(|_| "invalid u64".into())
}
fn amount(s: &str) -> Result<U256, String> {
    s.parse().map_err(|_| "invalid U256".into())
}
fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let network = number(args.first().ok_or("expected chain ID")?)?;
    let mut input = String::new();
    std::io::stdin()
        .take(16400)
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() >= 16400 {
        return Err("input too large".into());
    }
    let raw = hex::decode(input.trim()).map_err(|e| e.to_string())?;
    let claim = match &args[1..] {
        [] => inspect(&raw, network).map_err(|e| format!("{e:?}"))?,
        [address, nonce, rotation, installed, balance, base_fee, code] => {
            let account = SimulatedAccount {
                address: bytes(address)?,
                nonce: number(nonce)?,
                rotation: number(rotation)?,
                installed_key: if installed == "birth" {
                    None
                } else {
                    Some(bytes(installed)?)
                },
                balance: amount(balance)?,
                has_code: match code.as_str() {
                    "empty" => false,
                    "code" => true,
                    _ => return Err("expected empty or code".into()),
                },
            };
            let result = check_payment_authorization(&raw, network, amount(base_fee)?, &account)
                .map_err(|e| format!("{e:?}"))?;
            println!("proposed_next_nonce={} proposed_next_rotation={} proposed_next_commitment=0x{} max_cost={}",result.next_nonce,result.next_rotation,hex::encode(result.next_commitment),result.max_cost);
            result.claim
        }
        _ => return Err(
            "expected chain [address nonce rotation birth|commitment balance base_fee empty|code]"
                .into(),
        ),
    };
    println!(
        "signature_hash=0x{} transaction_id=0x{} claim_key=0x{}",
        hex::encode(claim.signature_hash),
        hex::encode(claim.transaction_id),
        hex::encode(claim.claim_key)
    );
    Ok(())
}
