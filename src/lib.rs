pub mod app;

#[cfg(target_arch = "wasm32")]
use tower::ServiceExt;
#[cfg(target_arch = "wasm32")]
use worker::{event, Context, Env, HttpRequest, Request, Response, Result, Router as WorkerRouter};

#[cfg(target_arch = "wasm32")]
async fn forward_to_axum(request: Request, app: axum::Router) -> Result<Response> {
    let request: HttpRequest = request.try_into()?;
    let response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    Response::try_from(response)
}

#[cfg(target_arch = "wasm32")]
#[event(fetch)]
pub async fn fetch(request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let app = app::router().map_err(|error| worker::Error::RustError(error.to_string()))?;
    WorkerRouter::with_data(app)
        .get_async("/api/health", |request, context| async move {
            forward_to_axum(request, context.data).await
        })
        .post_async("/api/test", |request, context| async move {
            forward_to_axum(request, context.data).await
        })
        .on_async("/api/*path", |request, context| async move {
            forward_to_axum(request, context.data).await
        })
        .run(request, env)
        .await
}
