use crate::{error::AppError, state::AppState};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};

pub async fn auth_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let auth_header = request
        .headers()
        .get("Authorization")
        .and_then(|header| header.to_str().ok())
        .ok_or(AppError::AuthError)?;

    let token = auth_header.strip_prefix("Bearer ").ok_or(AppError::AuthError)?;
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 0;
    decode::<crate::handlers::auth_handler::Claims>(
        token,
        &DecodingKey::from_secret(state.config.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|_| AppError::AuthError)?;

    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
        middleware,
    };
    use crate::mock::get_mock_state;
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_auth_middleware_missing_header() {
        let state = get_mock_state();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(middleware::from_fn_with_state(state, auth_middleware));

        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_auth_middleware_invalid_format() {
        let state = get_mock_state();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(middleware::from_fn_with_state(state, auth_middleware));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("Authorization", "InvalidToken")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_auth_middleware_checks_signature_and_expiration() {
        use jsonwebtoken::{encode, EncodingKey, Header};
        let state = get_mock_state();
        let sign = |key: &[u8], exp: i64| {
            let claims = serde_json::json!({"sub": "test", "role": "user", "exp": exp});
            encode(&Header::default(), &claims, &EncodingKey::from_secret(key)).unwrap()
        };
        let now = chrono::Utc::now().timestamp();
        let key = state.config.jwt_secret.as_bytes();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

        for (token, expected) in [
            (sign(key, now + 300), StatusCode::OK),
            (sign(key, now - 300), StatusCode::UNAUTHORIZED),
            (sign(b"wrong-key", now + 300), StatusCode::UNAUTHORIZED),
            (String::from("invalid"), StatusCode::UNAUTHORIZED),
        ] {
            let request = Request::builder()
                .uri("/")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    #[tokio::test]
    async fn test_auth_middleware_invalid_utf8() {
        let state = get_mock_state();
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(middleware::from_fn_with_state(state, auth_middleware));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header("Authorization", axum::http::HeaderValue::from_bytes(&[255]).unwrap()) // Invalid UTF-8
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
