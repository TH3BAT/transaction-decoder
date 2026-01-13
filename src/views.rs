use serde::Serialize;
use crate::transaction::Transaction;

#[derive(Serialize)]
pub struct TxView {
    pub txid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wtxid: Option<String>,

    pub version: u32,
    pub lock_time: u32,
    pub has_witness: bool,

    pub vin: Vec<TxInView>,
    pub vout: Vec<TxOutView>,
}

#[derive(Serialize)]
pub struct TxInView {
    pub prev_txid: String,
    pub vout: u32,
    pub script_sig: String,
    pub sequence: u32,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct TxOutView {
    pub value_sat: u64,
    pub value_btc: String,
    pub script_pubkey: String,
}

impl From<&Transaction> for TxView {
    fn from(tx: &Transaction) -> Self {
        TxView {
            // methods, not fields
            txid: tx.txid().to_hex_be(),
            wtxid: tx.wtxid().map(|w| w.to_hex_be()),

            version: tx.version,
            lock_time: tx.lock_time,
            has_witness: tx.has_witness,

            vin: tx.inputs.iter().map(|i| TxInView {
                prev_txid: i.previous_output.txid.to_hex_be(),
                vout: i.previous_output.vout,
                // scripts are bytes internally → hex string in JSON
                script_sig: hex::encode(&i.script_sig),
                sequence: i.sequence,
                // Witness is tuple struct: Witness(pub Vec<Vec<u8>>)
                witness: (!i.witness.0.is_empty()).then(|| {
                    i.witness.0.iter().map(|w| hex::encode(w)).collect()
                }),
            }).collect(),

            vout: tx.outputs.iter().map(|o| TxOutView {
                value_sat: o.value_sat,
                value_btc: sats_to_btc_string(o.value_sat),
                script_pubkey: hex::encode(&o.script_pubkey),
            }).collect(),
        }
    }
}

fn sats_to_btc_string(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}
