"""
An organisation's own benchmark: checks that a national or sector requirement adds
on top of the standard one.

A custom benchmark belongs to one device family (the audit's device type) and holds
checks written against the sections the module already collects. A check is one
regular expression over one section, and its compliant state is either "the pattern
is present" or "the pattern is absent" - the two judgments that cover a national
requirement without writing code. Checks are reported next to the standard ones and
count in the score; they have no automatic fix, so they are audit-only.
"""
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship

from app.core.database import Base

EXPECT_PRESENT = "present"
EXPECT_ABSENT = "absent"
EXPECTATIONS = (EXPECT_PRESENT, EXPECT_ABSENT)
SEVERITIES = ("high", "medium", "low", "info")
LEVELS = ("L1", "L2")


class CustomBenchmark(Base):
    """One organisation benchmark: a name, the family it applies to and its checks."""

    __tablename__ = "custom_benchmarks"

    id = Column(Integer, primary_key=True)
    name = Column(String(160), nullable=False)
    version = Column(String(60), nullable=True)
    description = Column(Text, nullable=True)
    device_type = Column(String(40), nullable=False, index=True)   # DeviceType value
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=True)

    checks = relationship("CustomBenchmarkCheck", cascade="all, delete-orphan", back_populates="benchmark",
                          order_by="CustomBenchmarkCheck.check_id")

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}".strip()


class CustomBenchmarkCheck(Base):
    """One check: a regular expression over one collected section, and which state is compliant."""

    __tablename__ = "custom_benchmark_checks"
    __table_args__ = (UniqueConstraint("benchmark_id", "check_id", name="uq_custom_check_id"),)

    id = Column(Integer, primary_key=True)
    benchmark_id = Column(Integer, ForeignKey("custom_benchmarks.id", ondelete="CASCADE"),
                          nullable=False, index=True)
    check_id = Column(String(60), nullable=False)          # "1.1" inside its benchmark
    title = Column(String(500), nullable=False)
    section = Column(String(30), nullable=True)            # benchmark numbering
    severity = Column(String(20), nullable=False, default="medium")
    level = Column(String(10), nullable=False, default="L1")
    section_name = Column(String(60), nullable=False)      # the dump section it reads
    pattern = Column(Text, nullable=False)                 # regular expression
    expectation = Column(String(12), nullable=False, default=EXPECT_PRESENT)
    remediation = Column(Text, nullable=True)
    manual = Column(Boolean, nullable=False, default=False)

    benchmark = relationship("CustomBenchmark", back_populates="checks")
