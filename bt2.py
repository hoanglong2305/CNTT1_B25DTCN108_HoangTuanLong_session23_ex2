# lỗi sai điều kiện phân quyền trong require_admin(): do sử dụng toán tử or -> bất cứ tài khoản nào hoạt động đều vượt quyền quản trị viên kể cả người dùng thường
# test case: Request delete /admin/courses/1 với header authorization: Bearer user-token -> trả về 200 OK(kì vọng cần trả về 403 Forbidden)

# lỗi sai middleware chặn API công khai: authentication_middleware kiểm tra bắt buộc header Authorization trên mọi request mà không loại trừ các endpoint công khai (public route). Do đó, gọi /health mà không có token sẽ bị từ chối ngay lập tức.
# test case: Request get /health -> trả về 401 Unauthorized (kì vọng cần trả về 200 OK)

# lỗi middleware chặn CORS Preflight Request: Trình duyệt tự động gửi preflight request bằng phương thức OPTIONS mà không đính kèm thông tin xác thực. Middleware chặn trước khi request tới bộ xử lý CORS, dẫn đến lỗi CORS trên trình duyệt
# test case: Request OPTIONS /courses kèm header Origin: http://localhost:5173 và Access-Control-Request-Method: GET -> middleware trả về 401 Unauthorized(kì vọng cần trả về 200OK hoặc 204 No Content)

# lỗi cấu hình CORS quá mở: Cấu hình cho phép tất cả các nguồn truy cập thay vì giới hạn đúng hai domain frontend đã chỉ định (http://localhost:3000, http://localhost:5173). Đồng thời, chuẩn CORS cấm sử dụng allow_origins=["*"] khi bật allow_credentials=True
# test case: Request GET /courses kèm header Origin: [https://unknown-website.com](https://unknown-website.com) -> Server trả về Access-Control-Allow-Origin (kì vòng không trả về Access-Control-Allow-Origin cho domain lạ)
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()

ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

TOKENS = {
    "admin-token": {
        "username": "admin01",
        "role": "admin",
        "is_active": True,
    },
    "user-token": {
        "username": "student01",
        "role": "user",
        "is_active": True,
    },
    "locked-token": {
        "username": "locked01",
        "role": "user",
        "is_active": False,
    },
}

PUBLIC_PATHS = {"/health", "/docs", "/openapi.json", "/redoc"}


@app.middleware("http")
async def custom_middleware(request: Request, call_next):
    if request.method == "OPTIONS" or request.url.path in PUBLIC_PATHS:
        response = await call_next(request)
        response.headers["X-System-Name"] = "Learning Management System"
        return response

    if "authorization" not in request.headers:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Authorization header is required"},
        )

    response = await call_next(request)
    response.headers["X-System-Name"] = "Learning Management System"
    return response


def get_current_user(token: str = Depends(oauth2_scheme)):
    user = TOKENS.get(token)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    if not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive or locked account",
        )

    return user


def require_admin(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin" or not current_user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin permission required",
        )
    return current_user


@app.get("/health")
def health_check():
    return {"status": "UP"}


@app.get("/courses")
def get_courses(current_user: dict = Depends(get_current_user)):
    return {
        "items": [
            {"id": 1, "name": "FastAPI Basic"},
            {"id": 2, "name": "FastAPI Security"},
        ]
    }


@app.delete("/admin/courses/{course_id}")
def delete_course(
    course_id: int,
    current_user: dict = Depends(require_admin),
):
    return {
        "message": f"Course {course_id} has been deleted",
        "deleted_by": current_user["username"],
    }