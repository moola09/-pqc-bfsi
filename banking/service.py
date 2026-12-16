from __future__ import annotations

import uuid
from sqlalchemy.orm import Session

from banking.models import Account, Customer, Transaction


class BankingError(Exception):
    """Domain error with HTTP status hint."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def create_customer(db: Session, name: str, email: str) -> Customer:
    existing = db.query(Customer).filter(Customer.email == email).first()
    if existing is not None:
        raise BankingError(f"Customer with email {email!r} already exists.", 409)

    customer = Customer(name=name, email=email)
    db.add(customer)
    db.commit()
    db.refresh(customer)
    return customer


def get_customer(db: Session, customer_id: int) -> Customer:
    customer = db.query(Customer).filter(Customer.id == customer_id).first()
    if customer is None:
        raise BankingError(f"Customer {customer_id} not found.", 404)
    return customer


def create_account(
    db: Session,
    customer_id: int,
    account_number: str | None = None,
    initial_balance: float = 0.0,
) -> Account:
    get_customer(db, customer_id)
    acct_num = account_number or f"BFSI{uuid.uuid4().hex[:12].upper()}"
    if db.query(Account).filter(Account.account_number == acct_num).first() is not None:
        raise BankingError(f"Account number {acct_num!r} already exists.", 409)

    account = Account(
        account_number=acct_num,
        balance=round(float(initial_balance), 2),
        customer_id=customer_id,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


def get_account_by_number(db: Session, account_number: str) -> Account:
    account = (
        db.query(Account).filter(Account.account_number == account_number).first()
    )
    if account is None:
        raise BankingError(f"Account {account_number!r} not found.", 404)
    return account


def deposit_funds(db: Session, account_number: str, amount: float) -> Account:
    if amount <= 0:
        raise BankingError("Deposit amount must be positive.", 400)
    account = get_account_by_number(db, account_number)
    account.balance = round(account.balance + amount, 2)
    db.commit()
    db.refresh(account)
    return account


def execute_transfer(
    db: Session,
    sender_account_number: str,
    receiver_account_number: str,
    amount: float,
) -> Transaction:
    if amount <= 0:
        raise BankingError("Transfer amount must be positive.", 400)
    if sender_account_number == receiver_account_number:
        raise BankingError("Sender and receiver accounts must differ.", 400)

    sender = get_account_by_number(db, sender_account_number)
    receiver = get_account_by_number(db, receiver_account_number)

    if sender.balance < amount:
        raise BankingError(
            f"Insufficient funds in account {sender_account_number}: "
            f"balance={sender.balance}, requested={amount}.",
            400,
        )

    sender.balance = round(sender.balance - amount, 2)
    receiver.balance = round(receiver.balance + amount, 2)
    tx = Transaction(
        sender_account_id=sender.id,
        receiver_account_id=receiver.id,
        amount=round(float(amount), 2),
        status="SUCCESS",
    )
    db.add(tx)
    db.commit()
    db.refresh(tx)
    return tx


def list_transactions(db: Session, limit: int = 100) -> list[Transaction]:
    return (
        db.query(Transaction)
        .order_by(Transaction.id.desc())
        .limit(limit)
        .all()
    )


def list_customers(db: Session, limit: int = 100) -> list[Customer]:
    return db.query(Customer).order_by(Customer.id.asc()).limit(limit).all()


def list_accounts(db: Session, limit: int = 100) -> list[Account]:
    return db.query(Account).order_by(Account.id.asc()).limit(limit).all()
