use serde::{Serialize, de::DeserializeOwned};

#[derive(Clone)]
pub struct Store {
    connection: redis::aio::ConnectionManager,
}
impl Store {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let client = redis::Client::open(url)?;
        let config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(std::time::Duration::from_secs(5)))
            .set_response_timeout(Some(std::time::Duration::from_secs(5)));
        Ok(Self {
            connection: redis::aio::ConnectionManager::new_with_config(client, config).await?,
        })
    }
    fn key(kind: &str, id: &str) -> String {
        format!("eid:rust:v1:{kind}:{id}")
    }
    pub async fn put<T: Serialize>(
        &self,
        kind: &str,
        id: &str,
        value: &T,
        ttl: u64,
    ) -> anyhow::Result<()> {
        let json = serde_json::to_string(value)?;
        redis::cmd("SET")
            .arg(Self::key(kind, id))
            .arg(json)
            .arg("EX")
            .arg(ttl)
            .query_async::<()>(&mut self.connection.clone())
            .await?;
        Ok(())
    }
    pub async fn get<T: DeserializeOwned>(
        &self,
        kind: &str,
        id: &str,
    ) -> anyhow::Result<Option<T>> {
        let value: Option<String> = redis::cmd("GET")
            .arg(Self::key(kind, id))
            .query_async(&mut self.connection.clone())
            .await?;
        Ok(value.map(|s| serde_json::from_str(&s)).transpose()?)
    }
    pub async fn consume<T: DeserializeOwned>(
        &self,
        kind: &str,
        id: &str,
    ) -> anyhow::Result<Option<T>> {
        let value: Option<String> = redis::cmd("GETDEL")
            .arg(Self::key(kind, id))
            .query_async(&mut self.connection.clone())
            .await?;
        Ok(value.map(|s| serde_json::from_str(&s)).transpose()?)
    }
    pub async fn ping(&self) -> bool {
        redis::cmd("PING")
            .query_async::<String>(&mut self.connection.clone())
            .await
            .is_ok()
    }
}
