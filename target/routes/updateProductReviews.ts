/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'
import { isPlainString } from '../lib/rgrValidation'

export function updateProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)
    // RGR-FIX V5 (CWE-943): the review id and message must be plain strings. A JSON
    // body such as {"id": {"$ne": -1}} is rejected, so a query operator can no longer
    // be smuggled into the selector; multi:false limits the update to a single row.
    const reviewId: unknown = req.body.id
    const reviewMessage: unknown = req.body.message
    if (!isPlainString(reviewId) || !isPlainString(reviewMessage)) {
      res.status(400).json({ error: 'Invalid review identifier or message' })
      return
    }
    db.reviewsCollection.update(
      { _id: reviewId },
      { $set: { message: reviewMessage } },
      { multi: false }
    ).then(
      (result: { modified: number, original: Array<{ author: any }> }) => {
        challengeUtils.solveIf(challenges.noSqlReviewsChallenge, () => { return result.modified > 1 }) // vuln-code-snippet hide-line
        challengeUtils.solveIf(challenges.forgedReviewChallenge, () => { return user?.data && result.original[0] && result.original[0].author !== user.data.email && result.modified === 1 }) // vuln-code-snippet hide-line
        res.json(result)
      }, (err: unknown) => {
        res.status(500).json(err)
      })
  }
}
