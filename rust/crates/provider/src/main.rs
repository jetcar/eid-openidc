#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let state = eid_provider::config::State::load().await?;
    let port = eid_provider::config::setting("SERVER_PORT", "8443").parse::<u16>()?;
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, eid_provider::http::router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
