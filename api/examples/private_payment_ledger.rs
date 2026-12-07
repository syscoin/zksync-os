//! Private operator ledger and offline proof-input export for a committed payment.
use alloy::hex;
use basic_system::system_implementation::flat_storage_model::AccountProperties;
use forward_system::run::{
    test_impl::{InMemoryPreimageSource, InMemoryTree},
    BlockContext,
};
use ruint::aliases::{B160, U256};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use zk_ee::common_structs::ProofData;
use zk_ee::system::metadata::chain_config::ChainConfig;
use zksync_os_api::dev_frame::{
    account_properties_key,
    block::run_development_payment_block,
    dev_commitment_key,
    payment::guest::{commitment, State},
    read_dev_account,
};
use zksync_os_interface::traits::EncodedTx;
const CHAIN: u64 = 31337;
const MAX_LINE: usize = 18000;
const GAS: u64 = 1_000_000;
struct Ledger {
    sender: [u8; 20],
    tree: InMemoryTree<false>,
    images: InMemoryPreimageSource,
    height: u64,
}
struct WitnessExport {
    height: u64,
    folder: PathBuf,
}

impl WitnessExport {
    fn from_args() -> io::Result<Option<Self>> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.is_empty() {
            return Ok(None);
        }
        if let [h, height, d, folder] = args.as_slice() {
            if h == "--export-witness-height" && d == "--export-witness-dir" {
                if let Some(height @ 1..=256) = height.to_str().and_then(|n| n.parse().ok()) {
                    return Ok(Some(Self {
                        height,
                        folder: PathBuf::from(folder),
                    }));
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::InvalidInput,
            "usage: private_payment_ledger [--export-witness-height 1..256 --export-witness-dir DIRECTORY]"))
    }
}

fn create_output(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn write_export(folder: &Path, words: &[u32], statement: &Value) -> io::Result<()> {
    let mut witness = io::BufWriter::new(create_output(&folder.join("witness.u32le"))?);
    for word in words {
        witness.write_all(&word.to_le_bytes())?;
    }
    witness.flush()?;
    witness.get_ref().sync_all()?;
    let mut descriptor = create_output(&folder.join("statement.json"))?;
    serde_json::to_writer_pretty(&mut descriptor, statement)?;
    descriptor.write_all(b"\n")?;
    descriptor.sync_all()
}

fn storage_commitment(l: &Ledger) -> State {
    State {
        root: *l.tree.storage_tree.root(),
        next_free_slot: l.tree.storage_tree.next_free_slot,
    }
}

fn field<'a>(q: &'a Value, name: &str) -> Result<&'a str, String> {
    q.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {name}"))
}
fn bytes(q: &Value, name: &str) -> Result<Vec<u8>, String> {
    hex::decode(field(q, name)?.strip_prefix("0x").ok_or("expected 0x")?)
        .map_err(|_| "invalid hex".into())
}
fn pref(b: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(b))
}
fn reply(
    state: &mut Option<Ledger>,
    q: Value,
    export: Option<&WitnessExport>,
) -> Result<Value, String> {
    let op = field(&q, "op")?;
    if op == "init" {
        if state.is_some() || q["chain_id"].as_u64() != Some(CHAIN) {
            return Err("invalid initialization".into());
        }
        let sender = bytes(&q, "sender")?
            .try_into()
            .map_err(|_| "invalid sender")?;
        let balance =
            U256::from_str_radix(field(&q, "balance")?, 10).map_err(|_| "invalid balance")?;
        let props = AccountProperties {
            balance,
            ..Default::default()
        };
        let mut l = Ledger {
            sender,
            tree: InMemoryTree::empty(),
            images: Default::default(),
            height: 0,
        };
        let key = account_properties_key(&sender);
        let hash = props.compute_hash();
        l.tree.cold_storage.insert(key, hash);
        l.tree.storage_tree.insert(&key, &hash);
        l.images.inner.insert(hash, props.encoding().to_vec());
        *state = Some(l);
    }
    let l = state.as_mut().ok_or("uninitialized")?;
    let root = |l: &Ledger| pref(l.tree.storage_tree.root().as_u8_array());
    let mut out = match op {
        "init" => json!({}),
        "snapshot" => {
            let addr: [u8; 20] = bytes(&q, "address")?
                .try_into()
                .map_err(|_| "invalid address")?;
            let a = read_dev_account(&mut l.tree, &mut l.images, &addr)
                .map_err(|e| format!("{e:?}"))?;
            let c = l
                .tree
                .cold_storage
                .get(&dev_commitment_key(&addr))
                .filter(|v| !v.is_zero())
                .map(|v| pref(v.as_u8_array()));
            json!({"address":pref(addr),"nonce":a.nonce,"balance":a.balance.to_string(),"commitment":c,"code_empty":a.observable_bytecode_len==0 && a.unpadded_code_len==0 && !a.versioning_data.is_delegated(),"base_fee":"1","block_gas_limit":GAS})
        }
        "submit" => {
            if field(&q, "parent")? != root(l) {
                return Err("stale parent".into());
            }
            if l.height >= 256 {
                return Err("session block limit".into());
            }
            let raw = bytes(&q, "raw")?;
            let ctx = BlockContext {
                eip1559_basefee: U256::ONE,
                coinbase: B160::from_be_bytes([0x96; 20]),
                block_number: l.height + 1,
                timestamp: l.height + 1,
                gas_limit: GAS,
                ..BlockContext::new_for_test()
            };
            let chain = ChainConfig::new(CHAIN, false, 1 << 24).unwrap();
            let tx = EncodedTx::Rlp(raw, l.sender.into());
            let parent = storage_commitment(l);
            let export = export.filter(|request| request.height == ctx.block_number);
            let witness = match export {
                Some(request) => {
                    let (words, digest) = forward_system::run::private_payment_witness(
                        chain,
                        ctx,
                        l.tree.clone(),
                        l.images.clone(),
                        tx.clone(),
                        ProofData {
                            state_root_view: parent,
                            last_block_timestamp: l.height,
                        },
                    )
                    .map_err(|e| format!("could not create private witness: {e:?}"))?;
                    Some((&request.folder, words, digest))
                }
                None => None,
            };
            let block =
                run_development_payment_block(chain, ctx, l.tree.clone(), l.images.clone(), tx)
                    .map_err(|e| format!("{e:?}"))?;
            for (k, v) in block.storage_writes {
                l.tree.cold_storage.insert(k, v);
                l.tree.storage_tree.insert(&k, &v);
            }
            l.images.inner.extend(block.preimages);
            let p = block.payment;
            if let Some((folder, words, digest)) = witness {
                let child = storage_commitment(l);
                if digest != commitment(chain, &ctx, l.height, parent, child, &p) {
                    return Err("witness output disagrees with the native payment receipt".into());
                }
                let statement = json!({
                    "schema": 1, "chain_id": CHAIN, "height": ctx.block_number,
                    "chain_config_hash": pref(chain.hash()), "previous_timestamp": l.height,
                    "timestamp": ctx.timestamp, "base_fee": ctx.eip1559_basefee.to_string(),
                    "coinbase": pref(ctx.coinbase.to_be_bytes::<20>()), "gas_limit": ctx.gas_limit,
                    "parent_root": pref(parent.root.as_u8_array()), "parent_next_free_slot": parent.next_free_slot,
                    "root": pref(child.root.as_u8_array()), "next_free_slot": child.next_free_slot,
                    "transaction_id": pref(p.transaction_id), "action_success": p.action_succeeded,
                    "execution_gas": p.execution_gas.to_string(), "state_gas": p.state_gas.to_string(),
                    "fee_burned": p.fee_burned.to_string(), "tip": p.tip.to_string(), "public_input": pref(digest)
                });
                write_export(folder, &words, &statement)
                    .map_err(|e| format!("witness export failed: {e}"))?;
            }
            l.height += 1;
            json!({"transaction_id":pref(p.transaction_id),"action_success":p.action_succeeded,"execution_gas":p.execution_gas.to_string(),"state_gas":p.state_gas.to_string(),"fee_burned":p.fee_burned.to_string(),"tip":p.tip.to_string()})
        }
        _ => return Err("unknown operation".into()),
    };
    out["ok"] = true.into();
    out["height"] = l.height.into();
    out["chain_id"] = CHAIN.into();
    out["root"] = root(l).into();
    Ok(out)
}
fn main() -> io::Result<()> {
    let export = WitnessExport::from_args()?;
    let mut state = None;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = Vec::new();
        loop {
            let b = input.fill_buf()?;
            if b.is_empty() {
                return Ok(());
            }
            let n = b
                .iter()
                .position(|c| *c == b'\n')
                .map_or(b.len(), |i| i + 1);
            if line.len() + n > MAX_LINE {
                return Err(io::ErrorKind::InvalidData.into());
            }
            line.extend_from_slice(&b[..n]);
            input.consume(n);
            if line.last() == Some(&b'\n') {
                break;
            }
        }
        let result = serde_json::from_slice(&line)
            .map_err(|_| "invalid JSON".into())
            .and_then(|q| reply(&mut state, q, export.as_ref()));
        writeln!(
            output,
            "{}",
            result.unwrap_or_else(|e| json!({"ok":false,"error":e}))
        )?;
        output.flush()?;
    }
}
