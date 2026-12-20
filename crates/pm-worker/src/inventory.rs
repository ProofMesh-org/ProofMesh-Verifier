use crate::Error;
use pm_verifier_contract::{
    InventoryBatch, INVENTORY_FIELDS, MAX_INVENTORY_PARTS, MAX_STAGED_INVENTORY_BYTES,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const PAGE_BYTES: usize = 8 * 1024 * 1024;
fn batch_id() -> String {
    hex::encode(Sha256::digest(
        format!("{:?}", std::time::SystemTime::now()).as_bytes(),
    ))
}

pub fn split_inventory(payload: &Value, limit: usize) -> Result<Vec<Value>, Error> {
    let mut caps = payload
        .get("capabilities")
        .and_then(Value::as_object)
        .cloned()
        .ok_or(Error::InvalidInventory)?;
    let mut fields = Vec::new();
    for name in INVENTORY_FIELDS {
        if let Some(value) = caps.remove(name) {
            let items = value.as_array().ok_or(Error::InvalidInventory)?.clone();
            fields.push((name, items));
        }
    }
    let mut pages: Vec<Map<String, Value>> = vec![Map::new()];
    for (name, items) in fields {
        for item in items {
            if !item.is_string() {
                return Err(Error::InvalidInventory);
            }
            let current = pages.last_mut().ok_or(Error::InvalidInventory)?;
            current
                .entry(name.to_string())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap()
                .push(item);
            if serde_json::to_vec(current)
                .map_err(|_| Error::InvalidInventory)?
                .len()
                > limit
            {
                let full = pages.pop().ok_or(Error::InvalidInventory)?;
                if full
                    .values()
                    .map(Value::to_string)
                    .map(|s| s.len())
                    .sum::<usize>()
                    > limit
                {
                    return Err(Error::InvalidInventory);
                }
                if pages.len() >= MAX_INVENTORY_PARTS as usize {
                    return Err(Error::InvalidInventory);
                }
                pages.push(Map::new());
            }
        }
    }
    let id = batch_id();
    let total = pages.len() as u16;
    let output: Vec<Value> = pages.into_iter().enumerate().map(|(index, page)| {
        json!({"capabilities": page, "inventory_batch": {"id": id, "index": index as u16, "total": total}})
    }).collect();
    if serde_json::to_vec(&output)
        .map_err(|_| Error::InvalidInventory)?
        .len()
        > MAX_STAGED_INVENTORY_BYTES
    {
        return Err(Error::InvalidInventory);
    }
    Ok(output)
}
pub fn batch(id: String, index: u16, total: u16) -> Result<InventoryBatch, Error> {
    if id.is_empty() || total == 0 || total > MAX_INVENTORY_PARTS || index >= total {
        return Err(Error::InvalidInventory);
    }
    Ok(InventoryBatch { id, index, total })
}
