use std::error::Error;
use transaction::Transaction;

mod transaction;
mod views;

pub fn decode(transaction_hex: &str) -> Result<String, Box<dyn Error>> {
    let hex_str = transaction_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(transaction_hex.trim());

    let bytes = hex::decode(hex_str)
        .map_err(|e| format!("hex decode error: {e}"))?;

    let (tx, consumed_len) = Transaction::decode(bytes.as_slice())
        .map_err(|e| format!("tx decode error: {e}"))?;

    if consumed_len < bytes.len() {
        return Err(format!(
            "tx decode warning: {} trailing bytes after transaction",
            bytes.len() - consumed_len
        ).into());
    }

    let view = views::TxView::from(&tx);
    Ok(serde_json::to_string_pretty(&view)?)
}
