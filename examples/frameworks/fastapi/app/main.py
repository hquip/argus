from fastapi import Depends, FastAPI

from app import repo

api = FastAPI()


@api.get("/items/{item_id}")
def item(item_id: str, q: str, session=Depends(repo.session)):
    repo.search(q)
    repo.run(item_id)


@api.get("/safe")
def safe(q: str, limit: int = 10):
    repo.search_safely(q)
    repo.page(limit)
