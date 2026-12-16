
from database.db import engine, Base
from banking import models
from security import models as security_models

def init_database():
    Base.metadata.create_all(bind=engine)
    print("Database initialized successfully!")

    print("Tables created:")
    for table in Base.metadata.sorted_tables:
        print(f"- {table.name}")


if __name__ == "__main__":
    init_database()
