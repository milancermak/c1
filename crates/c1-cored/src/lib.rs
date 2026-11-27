//! `c1-cored`: Durable C1 Core project coordinator daemon.

pub mod authority;
pub mod backups;
pub mod compaction;
pub mod compaction_prompts;
pub mod credentials;
pub mod evals;
pub mod exec_client;
pub mod glossary;
pub mod malleability;
pub mod mcp;
pub mod mcp_catalog;
pub mod mcp_client;
pub mod mcp_oauth;
pub mod mcp_secrets;
pub mod mcp_ssrf;
pub mod memory;
pub mod models;
pub mod module_share;
pub mod oauth;
pub mod paths;
pub mod profile;
pub mod remote_job;
pub mod security;
pub mod server;
pub mod shared;
pub mod web_gateway;
