use clap::Parser;

/// Transaction Decoder (v2.0)
#[derive(Parser)]
#[command(
    name = "Transaction Decoder",
    version = "2.0",
    about = "Bitcoin Transaction Decoder"
)]
struct Cli {
    /// Raw transaction hex (optionally 0x-prefixed). If you paste a 64-hex txid, the tool will warn you.
    transaction_hex: String,
}

fn main() {
    let cli = Cli::parse();

    let input = cli.transaction_hex.trim();
    let hex_str = input.strip_prefix("0x").unwrap_or(input);

    // Bonus UX: detect "this is probably a txid" (32 bytes = 64 hex chars)
    if is_probable_txid(hex_str) {
        eprintln!(
            "That looks like a txid (32 bytes / 64 hex chars).\n\
             This decoder expects *raw transaction hex* (the full serialized transaction).\n\
             Tip: get raw tx from your node (e.g., getrawtransaction ...) or a mempool source, then paste it here."
        );
        std::process::exit(2);
    }

    match transaction_decoder::decode(hex_str) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn is_probable_txid(s: &str) -> bool {
    s.len() == 64 && s.as_bytes().iter().all(|&b| matches!(b,
        b'0'..=b'9' |
        b'a'..=b'f' |
        b'A'..=b'F'
    ))
}
