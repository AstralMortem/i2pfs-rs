//! Desktop GUI: a controller task that owns the node, and an egui view on top.

pub mod controller;
#[cfg(feature = "gui")]
pub mod view;

#[cfg(test)]
mod tests;
