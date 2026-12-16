// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
pub(crate) use fast as halo;
pub(crate) use field14::Field;
pub(crate) use halo::pasta::vesta::Scalar as F;
use halo::{
    circuit::{Cell, Layouter, Region, Value},
    plonk::{Advice, Column, Error, Expression, Fixed, Instance, VirtualCells},
};

// Neptune and Zakura use the same Pasta field, with different
// ff versions. Cross that boundary only through canonical 32-byte encodings.
pub fn scalar(v: crate::circuit::NoteField) -> F {
    field14::PrimeField::from_repr(ff::PrimeField::to_repr(&v)).unwrap()
}

pub fn advice(
    region: &mut Region<'_, F>,
    col: Column<Advice>,
    row: usize,
    v: F,
) -> Result<Cell, Error> {
    Ok(region
        .assign_advice(|| "witness", col, row, || Value::known(v))?
        .cell())
}

pub fn fixed(
    region: &mut Region<'_, F>,
    col: Column<Fixed>,
    row: usize,
    v: F,
) -> Result<(), Error> {
    region.assign_fixed(|| "round key", col, row, || Value::known(v))?;
    Ok(())
}

pub fn query(m: &mut VirtualCells<'_, F>, col: Column<Fixed>) -> Expression<F> {
    m.query_fixed(col)
}

pub fn equal(region: &mut Region<'_, F>, a: Cell, b: Cell) -> Result<(), Error> {
    region.constrain_equal(a, b)
}

pub fn expose(
    layouter: &mut impl Layouter<F>,
    cell: Cell,
    col: Column<Instance>,
    row: usize,
) -> Result<(), Error> {
    layouter.constrain_instance(cell, col, row)
}
